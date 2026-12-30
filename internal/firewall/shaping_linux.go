package firewall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"firewall404/internal/policy"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Linux UAPI, include/uapi/linux/pkt_sched.h. The netlink package has no
// CAKE codec. Encode only these typed fields. Bandwidth is bytes per second.
const (
	cakeRate      = 2
	cakeFlow      = 5
	cakeNAT       = 11
	cakeIngress   = 15
	cakeHandle    = 0x404a0000
	ingressHandle = 0xffff0000
	cakePriority  = 40404
)

func shaperSupport() ShapingReport {
	var r ShapingReport
	for _, name := range []string{"sch_cake", "ifb", "sch_ingress", "cls_matchall", "act_mirred"} {
		if _, err := os.Stat("/sys/module/" + name); err == nil {
			r.Modules = append(r.Modules, name)
		} else {
			r.Missing = append(r.Missing, name)
		}
	}
	return r
}

type cakeOptions struct {
	rate               uint64
	flow, nat, ingress uint32
}

func wantCake(s policy.Shaper, down bool) cakeOptions {
	opt := cakeOptions{rate: uint64(s.Upload) * 125, flow: 4}
	if down {
		opt.rate = uint64(s.Download) * 125
		opt.ingress = 1
	}
	if s.Fair {
		opt.flow = 5 + opt.ingress
		opt.nat = 1
	}
	return opt
}
func addCake(index int, o cakeOptions) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWQDISC, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	req.AddData(&nl.TcMsg{Ifindex: int32(index), Parent: netlink.HANDLE_ROOT, Handle: cakeHandle})
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("cake")))
	opts := nl.NewRtAttr(nl.TCA_OPTIONS, nil)
	opts.AddRtAttr(cakeRate, nl.Uint64Attr(o.rate))
	opts.AddRtAttr(cakeFlow, nl.Uint32Attr(o.flow))
	if o.nat != 0 {
		opts.AddRtAttr(cakeNAT, nl.Uint32Attr(o.nat))
	}
	opts.AddRtAttr(cakeIngress, nl.Uint32Attr(o.ingress))
	req.AddData(opts)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	if err != nil {
		return fmt.Errorf("sch_cake or requested NAT mode unavailable: %w", err)
	}
	return nil
}

func readCake(index int) (cakeOptions, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETQDISC, unix.NLM_F_DUMP)
	req.AddData(&nl.TcMsg{Ifindex: int32(index)})
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWQDISC)
	if err != nil {
		return cakeOptions{}, err
	}
	for _, raw := range msgs {
		msg := nl.DeserializeTcMsg(raw)
		if int(msg.Ifindex) != index || msg.Parent != netlink.HANDLE_ROOT || msg.Handle != cakeHandle {
			continue
		}
		attrs, err := nl.ParseRouteAttr(raw[msg.Len():])
		if err != nil {
			return cakeOptions{}, err
		}
		var o cakeOptions
		for _, attr := range attrs {
			if attr.Attr.Type != nl.TCA_OPTIONS {
				continue
			}
			fields, err := nl.ParseRouteAttr(attr.Value)
			if err != nil {
				return o, err
			}
			for _, v := range fields {
				if len(v.Value) < 4 {
					continue
				}
				n := binary.NativeEndian.Uint32(v.Value)
				switch v.Attr.Type {
				case cakeRate:
					if len(v.Value) >= 8 {
						o.rate = binary.NativeEndian.Uint64(v.Value)
					}
				case cakeFlow:
					o.flow = n
				case cakeNAT:
					o.nat = n
				case cakeIngress:
					o.ingress = n
				}
			}
		}
		return o, nil
	}
	return cakeOptions{}, errors.New("missing CAKE qdisc")
}

func cakeAlias(s policy.Shaper) string { return "firewall404:cake:" + s.Device }
func shapeLink(name string) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) {
		return nil, nil
	}
	return l, err
}

type shapeObjects struct {
	wan, ifb             netlink.Link
	upload, download, in netlink.Qdisc
	redirect             netlink.Filter
	root                 string
}

func inspectShaper(s policy.Shaper, managed bool) (shapeObjects, error) {
	var x shapeObjects
	var err error
	x.wan, err = shapeLink(s.Device)
	if err != nil {
		return x, err
	}
	x.ifb, err = shapeLink(s.IFB())
	if err != nil {
		return x, err
	}
	if x.ifb != nil && (!managed || x.ifb.Type() != "ifb" || (x.ifb.Attrs().Alias != cakeAlias(s) && x.ifb.Attrs().Alias != cakeAlias(s)+":tx0")) {
		return x, fmt.Errorf("external IFB or link %s", s.IFB())
	}
	if x.wan != nil && x.wan.Type() == "ifb" {
		return x, errors.New("an IFB cannot be a WAN")
	}
	for _, link := range []netlink.Link{x.wan, x.ifb} {
		if link == nil {
			continue
		}
		qs, err := netlink.QdiscList(link)
		if err != nil {
			return x, err
		}
		for _, q := range qs {
			a := q.Attrs()
			if link == x.wan && a.Parent == netlink.HANDLE_ROOT {
				x.root = q.Type()
			}
			// Only kernel defaults have handle zero. Custom mq leaves, ingress,
			// clsact and other explicit qdiscs must never be overwritten.
			if a.Handle == 0 {
				continue
			}
			if managed && x.ifb != nil {
				if q.Type() == "cake" && a.Handle == cakeHandle && a.Parent == netlink.HANDLE_ROOT {
					if link == x.wan {
						x.upload = q
					} else {
						x.download = q
					}
					continue
				}
				if link == x.wan && q.Type() == "ingress" && a.Handle == ingressHandle {
					x.in = q
					continue
				}
			}
			return x, fmt.Errorf("%s has an external %s qdisc. Existing traffic control must be preserved", link.Attrs().Name, q.Type())
		}
	}
	if x.in != nil {
		filters, err := netlink.FilterList(x.wan, ingressHandle)
		if err != nil {
			return x, err
		}
		for _, f := range filters {
			m, ok := f.(*netlink.MatchAll)
			if !ok || m.Priority != cakePriority || m.Handle != 1 || m.Protocol != unix.ETH_P_ALL || len(m.Actions) != 1 || x.redirect != nil {
				return x, errors.New("external ingress filter")
			}
			action, ok := m.Actions[0].(*netlink.MirredAction)
			if !ok || action.MirredAction != netlink.TCA_EGRESS_REDIR || action.Ifindex != x.ifb.Attrs().Index {
				return x, errors.New("external redirect")
			}
			x.redirect = m
		}
	}
	return x, nil
}
func previewShaper(s policy.Shaper, managed bool) (string, error) {
	x, err := inspectShaper(s, managed)
	if err != nil {
		return "", err
	}
	if x.wan == nil {
		return "", fmt.Errorf("missing WAN %s", s.Device)
	}
	if strings.TrimSpace(x.root) == "" {
		x.root = "default"
	}
	return x.root, nil
}
func checkShaper(s policy.Shaper) error {
	x, err := inspectShaper(s, true)
	if err != nil {
		return err
	}
	if x.upload == nil || x.download == nil || x.redirect == nil || x.ifb.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("incomplete CAKE on %s", s.Device)
	}
	for i, link := range []netlink.Link{x.wan, x.ifb} {
		actual, err := readCake(link.Attrs().Index)
		if err != nil {
			return err
		}
		if actual != wantCake(s, i == 1) {
			return fmt.Errorf("unexpected CAKE settings on %s: %+v", link.Attrs().Name, actual)
		}
	}
	return nil
}
func removeShaper(s policy.Shaper) error {
	link, err := shapeLink(s.IFB())
	if err != nil || link == nil {
		return err
	}
	x, err := inspectShaper(s, true)
	if err != nil {
		return err
	}
	for i, q := range []netlink.Qdisc{x.upload, x.download} {
		if q == nil {
			continue
		}
		actual, readErr := readCake(q.Attrs().LinkIndex)
		if readErr != nil {
			return readErr
		}
		if actual != wantCake(s, i == 1) {
			return errors.New("CAKE settings changed externally. Refusing to delete")
		}
	}
	if x.redirect != nil {
		if err = netlink.FilterDel(x.redirect); err != nil {
			return err
		}
	}
	if x.in != nil {
		if err = netlink.QdiscDel(x.in); err != nil {
			return err
		}
	}
	if x.upload != nil {
		if err = netlink.QdiscDel(x.upload); err != nil {
			return err
		}
	}
	if x.ifb != nil {
		// Linux promotes a zero tx_queue_len to 1000 on IFF_NO_QUEUE
		// devices when attaching a qdisc. Preserve a later admin adjustment.
		if x.wan != nil && x.ifb.Attrs().Alias == cakeAlias(s)+":tx0" && x.wan.Attrs().TxQLen == 1000 {
			if err = netlink.LinkSetTxQLen(x.wan, 0); err != nil {
				return err
			}
		}
		return netlink.LinkDel(x.ifb)
	}
	return nil
}
func createShaper(s policy.Shaper) (err error) {
	x, err := inspectShaper(s, false)
	if err != nil {
		return err
	}
	if x.wan == nil {
		return errors.New("WAN missing")
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = s.IFB()
	attrs.Alias = cakeAlias(s)
	if x.wan.Attrs().TxQLen == 0 && x.root == "noqueue" {
		attrs.Alias += ":tx0"
	}
	attrs.MTU = x.wan.Attrs().MTU
	ifb := &netlink.Ifb{LinkAttrs: attrs}
	if err = netlink.LinkAdd(ifb); err != nil {
		return fmt.Errorf("IFB unavailable: %w", err)
	}
	if err = netlink.LinkSetAlias(ifb, attrs.Alias); err != nil {
		return errors.Join(err, netlink.LinkDel(ifb))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeShaper(s))
		}
	}()
	if err = addCake(ifb.Index, wantCake(s, true)); err != nil {
		return err
	}
	if err = netlink.LinkSetUp(ifb); err != nil {
		return err
	}
	index := x.wan.Attrs().Index
	if err = addCake(index, wantCake(s, false)); err != nil {
		return err
	}
	ingress := &netlink.Ingress{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: index, Parent: netlink.HANDLE_INGRESS, Handle: ingressHandle}}
	if err = netlink.QdiscAdd(ingress); err != nil {
		return fmt.Errorf("sch_ingress unavailable: %w", err)
	}
	redirect := &netlink.MatchAll{FilterAttrs: netlink.FilterAttrs{LinkIndex: index, Parent: ingressHandle, Handle: 1, Priority: cakePriority, Protocol: unix.ETH_P_ALL}, Actions: []netlink.Action{netlink.NewMirredAction(ifb.Index)}}
	if err = netlink.FilterAdd(redirect); err != nil {
		return fmt.Errorf("matchall or mirred unavailable: %w", err)
	}
	return checkShaper(s)
}
