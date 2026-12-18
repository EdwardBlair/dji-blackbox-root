# DJI Blackbox root

One DUML-over-USB root proof for Air 3S, Neo, Neo 2 and Avata 2. PyUSB is the only Python dependency. The script runs `id`, prints the result, deletes its proof file and returns InternalSto to the aircraft.

```sh
python3 -m pip install -r requirements.txt
python3 blackbox_root.py air3s
python3 blackbox_root.py neo
python3 blackbox_root.py neo2
python3 blackbox_root.py avata2
```

Run one profile at a time with its matching aircraft connected. The host needs `lsblk`, `findmnt`, `udisksctl`, `gdbus` and `sync` for the storage handoff. The script has been run on an Air 3S with build 18178. The other profiles use the live-proven Blackbox parameters in the research catalogue but have not been run from this standalone script.

Mavic 3 Thermal uses a different Blackbox path. Its separate proof is in `m3t_blackbox.py`.

```sh
python3 m3t_blackbox.py
```

For the M3T listener, the host USB/RNDIS interface must have an address on `192.168.42.0/24`. The tested aircraft answers at `192.168.42.2:2324`. The separate script stages an empty SD-card trigger, removes it afterwards and returns the card to the aircraft. This standalone M3T script has not yet had a live run.
