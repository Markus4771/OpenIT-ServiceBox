import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import app

class AppTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_state = app.STATE
        app.STATE = Path(self.temp.name)
        app.init_db()

    def tearDown(self):
        app.STATE = self.old_state
        self.temp.cleanup()

    def test_version(self):
        self.assertTrue(app.VERSION.startswith("0."))

    def test_system_info(self):
        self.assertGreater(app.system_info()["cpu_count"], 0)

    def test_authentication(self):
        app.create_user("admin","admin","a-long-test-password")
        self.assertTrue(app.authenticate("admin","a-long-test-password"))
        self.assertFalse(app.authenticate("admin","wrong"))
        self.assertFalse(app.authenticate("missing","wrong"))
        token = app.new_session("admin")
        self.assertEqual(app.session_user(token)["role"],"admin")
        app.revoke(token)
        self.assertIsNone(app.session_user(token))

    def test_bind(self):
        self.assertEqual(app.bind_address(),"127.0.0.1")
        with self.assertRaises(ValueError):
            app.set_bind("0.0.0.0")
        app.create_user("admin","admin","a-long-test-password")
        app.set_bind("0.0.0.0")
        self.assertEqual(app.bind_address(),"0.0.0.0")

    def test_module_preferences(self):
        self.assertFalse(app.module_preferences()["pxe"])
        app.set_module("pxe",1,"admin")
        self.assertTrue(app.module_preferences()["pxe"])
        app.set_module("pxe",0,"admin")
        self.assertFalse(app.module_preferences()["pxe"])
        with self.assertRaises(ValueError):
            app.set_module("unknown",1,"admin")
        with app.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM audit").fetchone()[0],2)

    def test_network_roles(self):
        rows = [("eth0","up","aa:bb:cc:dd:ee:01"),("eth1","up","aa:bb:cc:dd:ee:02")]
        with patch.object(app,"interfaces",return_value=rows):
            app.set_network_role("eth0","pxe","admin")
            self.assertEqual(app.network_roles()["eth0"],(rows[0][2],"pxe"))
            with self.assertRaises(ValueError):
                app.set_network_role("eth1","pxe","admin")
            self.assertIn("Standardroute",app.pxe_precheck(rows,app.network_roles(),[("4","10.0.0.1","eth0","")]))
            app.set_network_role("eth0","none","admin")
            self.assertEqual(app.network_roles(),{})
            with self.assertRaises(ValueError):
                app.set_network_role("lo","pxe","admin")

    def test_system_inventory_without_commands(self):
        with patch.object(app,"read_command",return_value=None):
            self.assertEqual(len(app.service_inventory()),len(app.SYSTEM_SERVICES))
            self.assertIsNone(app.block_devices())
            self.assertIsNone(app.pending_updates())
            self.assertIn("nicht lesbar",app.service_log())
            self.assertIn("Systemverwaltung",app.system_page({"role":"technician"}))

    def test_system_checks(self):
        self.assertIn(("SQLite","OK"),app.system_checks())

    def test_boot_profiles(self):
        app.boot_root().mkdir()
        (app.boot_root()/"vmlinuz").write_bytes(b"test")
        (app.boot_root()/"initrd.img").write_bytes(b"test")
        app.add_boot_entry("Test Linux","vmlinuz","initrd.img","quiet","admin")
        entry = app.boot_entries()[0]["id"]
        self.assertNotIn("kernel vmlinuz",app.boot_menu())
        app.toggle_boot_entry(entry,1,"admin")
        self.assertIn("kernel vmlinuz quiet",app.boot_menu())
        self.assertIn("initrd initrd.img",app.boot_menu())
        with self.assertRaises(ValueError):
            app.add_boot_entry("Test","../secret","","","admin")
        with self.assertRaises(ValueError):
            app.add_boot_entry("Test","vmlinuz","","quiet; shell","admin")
        (app.boot_root()/"vmlinuz").unlink()
        self.assertNotIn("kernel vmlinuz",app.boot_menu())

    def test_clonezilla_network_migration(self):
        prefix = "clonezilla-0123456789abcdef"
        app.boot_root().mkdir()
        for suffix in ("-vmlinuz","-initrd.img","-filesystem.squashfs"):
            (app.boot_root()/(prefix+suffix)).write_bytes(b"test")
        original = "boot=live net.ifnames=0 ip=:::::eth0:dhcp fetch=http://192.168.77.1:8081/"+prefix+"-filesystem.squashfs live-netdev=eth0"
        with app.db() as c:
            c.execute("INSERT INTO boot_entries(title,kernel,initrd,args,enabled) VALUES (?,?,?,?,1)",("Clonezilla Live 01234567",prefix+"-vmlinuz",prefix+"-initrd.img",original))
        app.init_db()
        args = app.boot_entries()[0]["args"]
        self.assertIn("ip=eth0:${net0/ip}:${net0/netmask}::",args)
        self.assertNotIn("ip=:::::",args)
        self.assertEqual(args.count("live-netdev=eth0"),1)
        self.assertIn("fetch=http://192.168.77.1:8081/"+prefix+"-filesystem.squashfs",args)
        app.init_db()
        self.assertEqual(app.boot_entries()[0]["args"],args)
        self.assertIn(args,app.boot_menu())
        self.assertIn("initrd "+prefix+"-initrd.img || exit",app.boot_menu())
        with self.assertRaises(ValueError):
            app.add_boot_entry("Test",prefix+"-vmlinuz","","ip=${net0/ip}","admin")

    def test_gparted_import(self):
        import hashlib
        from types import SimpleNamespace
        app.boot_root().mkdir()
        iso = app.boot_root()/"gparted.iso"
        iso.write_bytes(b"test iso")
        digest = hashlib.sha256(b"test iso").hexdigest()
        def extract(command, **kwargs):
            Path(command[-1]).write_bytes(b"hsqs-test")
            return SimpleNamespace(returncode=0,stderr="")
        with patch.object(app,"validate_boot_network"), patch.object(app,"MIN_FREE",0), patch.object(app.subprocess,"run",side_effect=extract):
            app.debian_live_import("gparted",iso.name,digest,"192.168.77.1","admin")
        row = app.boot_entries()[0]
        self.assertEqual(row["enabled"],0)
        self.assertTrue(row["title"].startswith("GParted Live"))
        self.assertIn("ip=eth0:${net0/ip}:${net0/netmask}::",row["args"])
        self.assertNotIn("ocs_live_run",row["args"])
        app.toggle_boot_entry(row["id"],1,"admin")
        self.assertIn(row["kernel"],app.boot_menu())
        with self.assertRaises(ValueError):
            app.delete_boot_file(row["kernel"].replace("-vmlinuz","-filesystem.squashfs"),"admin")

    def test_systemrescue_import(self):
        import hashlib
        from types import SimpleNamespace
        app.boot_root().mkdir()
        iso = app.boot_root()/"systemrescue.iso"
        iso.write_bytes(b"test iso")
        digest = hashlib.sha256(b"test iso").hexdigest()
        payload = b"hsqs-test"
        def extract(command, **kwargs):
            path = command[-2]
            data = (hashlib.sha512(payload).hexdigest()+"  airootfs.sfs\n").encode() if path.endswith(".sha512") else payload
            Path(command[-1]).write_bytes(data)
            return SimpleNamespace(returncode=0,stderr="")
        with patch.object(app,"validate_boot_network"), patch.object(app,"MIN_FREE",0), patch.object(app.subprocess,"run",side_effect=extract):
            app.systemrescue_import(iso.name,digest,"192.168.77.1","admin")
        row = app.boot_entries()[0]
        prefix = "systemrescue-"+digest[:16]
        self.assertEqual(row["enabled"],0)
        self.assertIn("archisobasedir="+prefix,row["args"])
        self.assertIn("BOOTIF=01-${net0/mac:hexhyp}",row["args"])
        self.assertEqual(app.systemrescue_http_name("/"+prefix+"/x86_64/airootfs.sfs"),prefix+"-airootfs.sfs")
        self.assertIsNone(app.systemrescue_http_name("/"+prefix+"/../airootfs.sfs"))
        app.toggle_boot_entry(row["id"],1,"admin")
        self.assertIn(row["kernel"],app.boot_menu())
        with self.assertRaises(ValueError):
            app.delete_boot_file(prefix+"-airootfs.sha512","admin")
        (app.boot_root()/(prefix+"-airootfs.sfs")).unlink()
        self.assertNotIn(row["kernel"],app.boot_menu())

    def test_rescue_download_catalog(self):
        for kind,(_,version,name,url,digest) in app.RESCUE_DOWNLOADS.items():
            self.assertTrue(name.endswith("-amd64.iso"))
            self.assertTrue(url.startswith("https://"))
            self.assertEqual(len(digest),64)
        self.assertIn("Installieren",app.rescue_download_panel({"role":"admin"},"test"))
        self.assertNotIn("<button>Installieren",app.rescue_download_panel({"role":"technician"},"test"))
        with self.assertRaises(ValueError):
            app.start_rescue_job("unknown","admin")
        redirect = app.RescueRedirect()
        for url in ("http://downloads.sourceforge.net/a","https://127.0.0.1/a","https://evil.example/a"):
            with self.assertRaises(ValueError):
                redirect.redirect_request(None,None,302,"",{},url)

    def test_rescue_installed_and_duplicate_guard(self):
        digest = app.RESCUE_DOWNLOADS["gparted"][4]
        prefix = "gparted-"+digest[:16]
        app.boot_root().mkdir()
        for suffix in ("-vmlinuz","-initrd.img","-filesystem.squashfs"):
            (app.boot_root()/(prefix+suffix)).write_bytes(b"test")
        with app.db() as c:
            c.execute("INSERT INTO boot_entries(title,kernel,initrd,args,enabled) VALUES (?,?,?,?,0)",("GParted Live "+digest[:8],prefix+"-vmlinuz",prefix+"-initrd.img","boot=live"))
        self.assertTrue(app.rescue_installed("gparted"))
        with self.assertRaisesRegex(ValueError,"bereits installiert"):
            app.start_rescue_job("gparted","admin")
        panel = app.rescue_download_panel({"role":"admin"},"test")
        self.assertIn("Installiert",panel)
        self.assertIn("Aktivieren",panel)
        self.assertIn("Profil entfernen",panel)
        self.assertIn("/rescue-status.js",panel)
        self.assertNotIn("/rescue-status.js",app.rescue_download_panel({"role":"admin"},"test",fragment=True))
        (app.boot_root()/(prefix+"-filesystem.squashfs")).unlink()
        self.assertFalse(app.rescue_installed("gparted"))

    def test_rescue_menu_categories_and_gui(self):
        app.boot_root().mkdir()
        for kind in ("clonezilla","gparted","systemrescue"):
            prefix = kind+"-0123456789abcdef"
            suffixes = ("-vmlinuz","-initrd.img")
            suffixes += ("-airootfs.sfs","-airootfs.sha512") if kind=="systemrescue" else ("-filesystem.squashfs",)
            for suffix in suffixes:
                (app.boot_root()/(prefix+suffix)).write_bytes(b"test")
            with app.db() as c:
                c.execute("INSERT INTO boot_entries(title,kernel,initrd,args,enabled) VALUES (?,?,?,?,1)",(kind,prefix+"-vmlinuz",prefix+"-initrd.img","quiet"))
        menu = app.boot_menu()
        self.assertIn("item --gap -- --- Backup und Wiederherstellung ---",menu)
        self.assertIn("item --gap -- --- Partitionierung ---",menu)
        self.assertIn("item --gap -- --- Rettung und Diagnose ---",menu)
        self.assertIn("item gui3 systemrescue (grafisch)",menu)
        self.assertIn("kernel systemrescue-0123456789abcdef-vmlinuz quiet dostartx || exit",menu)
        self.assertIn("kernel systemrescue-0123456789abcdef-vmlinuz quiet || exit",menu)
        self.assertIn("8 GiB",app.rescue_download_panel({"role":"admin"},"test"))

    def test_rescue_uninstall_and_timeout(self):
        digest = app.RESCUE_DOWNLOADS["gparted"][4]
        prefix = "gparted-"+digest[:16]
        app.boot_root().mkdir()
        for suffix in ("-vmlinuz","-initrd.img","-filesystem.squashfs"):
            (app.boot_root()/(prefix+suffix)).write_bytes(b"test")
        with app.db() as c:
            c.execute("INSERT INTO boot_entries(title,kernel,initrd,args,enabled) VALUES (?,?,?,?,1)",("GParted Live "+digest[:8],prefix+"-vmlinuz",prefix+"-initrd.img","quiet"))
        row = app.boot_entries()[0]
        self.assertIn("GParted Live "+app.RESCUE_DOWNLOADS["gparted"][1],app.boot_menu())
        with self.assertRaises(ValueError):
            app.uninstall_rescue(row["id"],"admin")
        app.set_boot_menu_timeout(30,"admin")
        self.assertIn("--timeout 30000",app.boot_menu())
        with self.assertRaises(ValueError):
            app.set_boot_menu_timeout(0,"admin")
        app.toggle_boot_entry(row["id"],0,"admin")
        app.add_boot_entry("Shared kernel",prefix+"-vmlinuz","","quiet","admin")
        app.uninstall_rescue(row["id"],"admin")
        self.assertTrue((app.boot_root()/(prefix+"-vmlinuz")).exists())
        self.assertTrue((app.boot_root()/(prefix+"-filesystem.squashfs")).exists())
        self.assertFalse(app.rescue_installed("gparted"))
        self.assertEqual(len(app.boot_entries()),1)

    def test_memtest_menu(self):
        app.boot_root().mkdir()
        with self.assertRaises(ValueError):
            app.set_memtest(1,"admin")
        for name in app.MEMTEST_FILES:
            (app.boot_root()/name).write_bytes(b"test")
        app.set_memtest(1,"admin")
        menu = app.boot_menu()
        self.assertIn("Hardwarediagnose",menu)
        self.assertIn("chain memtest86plus-x64.efi",menu)
        self.assertIn("kernel memtest86plus-x64.bin",menu)
        with self.assertRaises(ValueError):
            app.delete_boot_file(app.MEMTEST_FILES[0],"admin")
        app.set_memtest(0,"admin")
        self.assertNotIn("item memtest",app.boot_menu())

    def test_hardware_dashboard_and_antivirus(self):
        with patch.object(app,"cpu_usage",return_value=25), patch.object(app,"memory_metrics",return_value=(1024**3,4*1024**3)):
            self.assertIn('value="25"',app.hardware_dashboard())
        with patch.object(app,"antivirus_status",return_value=[("ClamAV","Test")]), patch.object(app,"hardware_disk_inventory",return_value=[{"name":"sdb","tran":"usb","size":1024**3}]):
            self.assertIn("sdb",app.antivirus_page({"role":"admin"},"test"))
            self.assertIn("FreshClam starten",app.antivirus_page({"role":"admin"},"test"))
            self.assertNotIn("FreshClam starten",app.antivirus_page({"role":"technician"},"test"))

    def test_antivirus_inbox_and_job_display(self):
        inbox = app.antivirus_inbox()
        self.assertEqual(inbox,app.STATE/"scan-inbox")
        with app.db() as c:
            c.execute("INSERT INTO antivirus_jobs(created,actor,state,message) VALUES (0,'admin','infected','<sample>')")
        page = app.antivirus_jobs_html({"role":"admin"},"test")
        self.assertIn("Funde gemeldet",page)
        self.assertIn("&lt;sample&gt;",page)
        self.assertNotIn("Prüfbereich scannen",app.antivirus_jobs_html({"role":"technician"},"test"))
        inbox.rmdir()
        inbox.symlink_to("/tmp",target_is_directory=True)
        with self.assertRaises(ValueError):
            app.antivirus_inbox()

    def test_antivirus_summary_and_states(self):
        empty = "Scanned files: 0\nInfected files: 0\n"
        clean = "Scanned files: 2\nInfected files: 0\n"
        found = "/sample: Eicar-Test-Signature FOUND\nScanned files: 1\nInfected files: 1\n"
        self.assertEqual(app.antivirus_final_state(0,empty),"empty")
        self.assertEqual(app.antivirus_final_state(0,clean),"done")
        self.assertEqual(app.antivirus_final_state(1,found),"infected")
        self.assertEqual(app.antivirus_final_state(0,""),"error")
        self.assertEqual(app.antivirus_final_state(0,clean+"Total errors: 1\n"),"error")
        self.assertEqual(app.antivirus_final_state(2,clean),"error")
        with app.db() as c:
            c.execute("INSERT INTO antivirus_jobs(created,actor,state,message) VALUES (0,'admin','done',?)",(empty,))
        self.assertIn("Keine Dateien geprüft",app.antivirus_jobs_html({"role":"admin"},"test"))
        self.assertIn("antivirus-status.js",app.antivirus_jobs_html({"role":"admin"},"test"))
        self.assertNotIn("<script",app.antivirus_jobs_html({"role":"admin"},"test",fragment=True))

    def test_antivirus_missing_engine(self):
        with patch.object(app.os,"access",return_value=False):
            with self.assertRaises(ValueError):
                app.start_antivirus_scan("admin")

    def test_hardware_page(self):
        with patch.object(app,"read_command",return_value=None), patch.object(app,"block_devices",return_value=[("sda","disk","10 GiB","","")]):
            self.assertIn("SMART lesen",app.hardware_page({"role":"admin"},"test"))
            self.assertNotIn("SMART lesen",app.hardware_page({"role":"technician"},"test"))

    def test_upload_and_checksum(self):
        import io
        import hashlib
        app.boot_root().mkdir()
        data = b"test image"
        expected = hashlib.sha256(data).hexdigest()
        with patch.object(app,"MIN_FREE",0):
            self.assertEqual(app.import_boot_stream("test.iso",io.BytesIO(data),len(data),expected),expected)
            self.assertEqual(app.boot_checksum("test.iso"),expected)
            with self.assertRaises(ValueError):
                app.import_boot_stream("bad.iso",io.BytesIO(data),len(data),"0"*64)
            self.assertFalse((app.boot_root()/"bad.iso").exists())
            with self.assertRaises(ValueError):
                app.import_boot_stream("test.iso",io.BytesIO(data),len(data))
        app.delete_boot_file("test.iso","admin")
        self.assertFalse((app.boot_root()/"test.iso").exists())

    def test_boot_network_rejects_public_or_missing_role(self):
        for addr in ("0.0.0.0","127.0.0.1","8.8.8.8"):
            with self.assertRaises(ValueError):
                app.validate_boot_network(addr)
        with patch.object(app,"interfaces",return_value=[]):
            with self.assertRaises(ValueError):
                app.validate_boot_network("192.168.77.1")

    def test_loader_inventory(self):
        app.boot_root().mkdir()
        self.assertEqual(len(app.loader_inventory()),3)
        (app.boot_root()/"ipxe.efi").write_bytes(b"bad")
        self.assertEqual(app.loader_inventory()[1][1],"Format ungeprüft/abweichend")
        data = bytearray(512)
        data[:2] = b"MZ"
        data[60:64] = (128).to_bytes(4,"little")
        data[128:132] = b"PE\x00\x00"
        data[132:134] = (0x8664).to_bytes(2,"little")
        (app.boot_root()/"ipxe.efi").write_bytes(data)
        self.assertEqual(app.loader_inventory()[1][1],"Formatvorprüfung OK")

    def test_boot_plan(self):
        import ipaddress
        with patch.object(app,"validate_boot_network",return_value=ipaddress.IPv4Network("192.168.77.0/24")), patch.object(app,"network_roles",return_value={"eth1":("aa","pxe")}), patch.object(app,"interfaces",return_value=[("eth1","up","aa")]):
            plan = app.boot_plan("192.168.77.1")
            self.assertIn("port=0",plan)
            self.assertIn("enable-tftp=eth1",plan)
            self.assertNotIn("dhcp-range=",plan)

    def test_dhcp_plan(self):
        import ipaddress
        with patch.object(app,"validate_boot_network",return_value=ipaddress.IPv4Network("192.168.77.0/24")), patch.object(app,"boot_plan",return_value="# Preview\nport=0\n"):
            plan = app.dhcp_plan("192.168.77.1","dhcp","192.168.77.100","192.168.77.150")
            self.assertIn("dhcp-range=192.168.77.100,192.168.77.150",plan)
            self.assertIn("dhcp-boot=tag:ipxe,http://192.168.77.1:8081/menu.ipxe",plan)
            self.assertIn("dhcp-range=192.168.77.0,proxy",app.dhcp_plan("192.168.77.1","proxy"))
            for first,last in [("192.168.77.1","192.168.77.20"),("192.168.78.1","192.168.78.20"),("192.168.77.200","192.168.77.100")]:
                with self.assertRaises(ValueError):
                    app.dhcp_plan("192.168.77.1","dhcp",first,last)

    def test_rate_limit(self):
        for _ in range(8):
            self.assertTrue(app.allow_attempt("127.0.0.1"))
        self.assertFalse(app.allow_attempt("127.0.0.1"))

if __name__ == "__main__":
    unittest.main()

class HelperTests(unittest.TestCase):
    def test_smart_usb_type_selection(self):
        import helper
        import subprocess
        from pathlib import Path
        output = "/dev/sdb -d sntrealtek # USB NVMe\n/dev/sdc -d sat # USB SATA\n/dev/sdd -d megaraid,0 # unsupported\n"
        with patch.object(helper.subprocess,"run",return_value=subprocess.CompletedProcess([],0,output,"")):
            self.assertEqual(helper.smart_detect_type(Path("/dev/sdb")),"sntrealtek")
            self.assertEqual(helper.smart_detect_type(Path("/dev/sdc")),"sat")
            self.assertIsNone(helper.smart_detect_type(Path("/dev/sdd")))
            self.assertIsNone(helper.smart_detect_type(Path("/dev/sda")))

    def test_smart_status_unknown_and_failure(self):
        self.assertIn("Nicht verfügbar",app.smart_result_html({}))
        result = {"smart":{"smart_status":{"passed":False},"nvme_smart_health_information_log":{"media_errors":0}}}
        self.assertIn("WARNUNG",app.smart_result_html(result))
        self.assertIn("NVMe-Medienfehler",app.smart_result_html(result))

    def test_hardware_invalid_device(self):
        import helper
        for name in ("../../etc/passwd","sda1","dm-0","--help"):
            with self.assertRaises(ValueError):
                helper.hardware_health("smart-read",name)

    def test_allowlist(self):
        import helper
        self.assertIn('nmap',helper.command('install','nmap'))
        for action,target in [('install','dnsmasq'),('restart','ssh.service'),('install','--help')]:
            with self.assertRaises(ValueError):
                helper.command(action,target)

    def test_pxe_allowlist_and_gate(self):
        import helper
        self.assertEqual(helper.command("stop","openit-pxe.service"),["/usr/bin/systemctl","stop","--","openit-pxe.service"])
        self.assertIn("journalctl",helper.command("journal","openit-boot.service")[0])
        for action,target in [("enable","openit-pxe.service"),("journal","ssh.service"),("start","dnsmasq.service")]:
            with self.assertRaises(ValueError):
                helper.command(action,target)
        with patch.object(helper,"verify_pxe",side_effect=ValueError("not approved")), patch.object(helper.subprocess,"run") as run:
            self.assertFalse(helper.execute("start","openit-pxe.service")["ok"])
            run.assert_not_called()

    def test_pxe_web_controls(self):
        with patch.object(app,"service_inventory",return_value=[]):
            self.assertIn("PXE-Dienstverwaltung",app.pxe_controls({"role":"technician"},"token"))
            self.assertNotIn('name="operation"',app.pxe_controls({"role":"technician"},"token"))
            self.assertIn("Netzisolation geprüft",app.pxe_controls({"role":"admin"},"token"))

    def test_pxe_result_empty(self):
        self.assertIn("Aktion erfolgreich.",app.pxe_result("openit-pxe.service","stop",{"ok":True,"message":"\n"}))
        self.assertIn("Aktion fehlgeschlagen.",app.pxe_result("openit-pxe.service","start",{"ok":False,"message":""}))
        self.assertIn("&lt;test&gt;",app.pxe_result("openit-pxe.service","journal",{"ok":True,"message":"<test>"}))

    def test_pxe_stop_checks_state(self):
        import helper
        import subprocess
        results = [subprocess.CompletedProcess([],0,"",""),subprocess.CompletedProcess([],0,"inactive\n","")]
        with patch.object(helper.subprocess,"run",side_effect=results):
            result = helper.execute("stop","openit-pxe.service")
            self.assertTrue(result["ok"])
            self.assertIn("inactive",result["message"])
        results = [subprocess.CompletedProcess([],0,"",""),subprocess.CompletedProcess([],0,"active\n","")]
        with patch.object(helper.subprocess,"run",side_effect=results):
            self.assertFalse(helper.execute("stop","openit-pxe.service")["ok"])

    def test_pxe_gate_error_visible(self):
        import helper
        with patch.object(helper,"verify_pxe",side_effect=ValueError("Konfiguration geändert")),patch.object(helper.subprocess,"run") as run:
            result = helper.execute("start","openit-pxe.service")
            self.assertFalse(result["ok"])
            self.assertIn("Konfiguration geändert",result["message"])
            run.assert_not_called()

    def test_parse_leases(self):
        import helper, ipaddress
        raw = "200 aa:bb:cc:dd:ee:ff 192.168.77.135 client *\n50 aa:bb:cc:dd:ee:01 192.168.77.136 expired *\n0 aa:bb:cc:dd:ee:02 192.168.0.10 outside *\ninvalid\n"
        rows = helper.parse_leases(raw,ipaddress.IPv4Network("192.168.77.0/24"),100)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["ip"],"192.168.77.135")

    def test_lease_view_escapes(self):
        html = app.lease_view({"ok":True,"leases":[{"ip":"192.168.77.135","mac":"aa:bb:cc:dd:ee:ff","host":"<test>","expires":0}]})
        self.assertIn("&lt;test&gt;",html)
        self.assertIn("Unbegrenzt",html)

    def test_stage_rejects_raw_config(self):
        import helper
        with patch.object(helper,"generate_config") as generate:
            result = helper.execute("stage-config",'{"config":"port=53"}')
            self.assertFalse(result["ok"])
            generate.assert_not_called()

    def test_stage_validated_only(self):
        import helper
        with patch.object(helper,"generate_config",return_value="port=0\n"),patch.object(helper,"test_config") as check,patch.object(helper,"atomic_root_write") as write:
            result = helper.execute("stage-config",'{"address":"192.168.77.1","mode":"tftp","first":"","last":""}')
            self.assertTrue(result["ok"])
            check.assert_called_once_with("port=0\n")
            self.assertEqual(write.call_args.args[0],helper.STAGE)

    def test_rescue_catalog(self):
        self.assertIn("Clonezilla Live",app.rescue_catalog())
        self.assertIn("BIOS/UEFI praktisch bestätigt",app.rescue_catalog())
        self.assertIn("PXE-Konsole mit 8 GiB praktisch bestätigt",app.rescue_catalog())

    def test_clonezilla_requires_hash(self):
        with patch.object(app,"validate_boot_network") as validate:
            with self.assertRaises(ValueError):
                app.clonezilla_import("clonezilla.iso","","192.168.77.1","admin")
            validate.assert_not_called()
