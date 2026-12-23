
/* WARNING: Removing unreachable block (ram,0x0001400038f8) */

undefined1 __aarch64_swp8_acq_rel(void)

{
  char cVar1;
  bool bVar2;
  undefined8 in_x0;
  undefined8 uVar3;
  undefined8 *in_x1;
  
  do {
    uVar3 = *in_x1;
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar2) {
      *in_x1 = in_x0;
      cVar1 = ExclusiveMonitorsStatus();
    }
  } while (cVar1 != '\0');
  return (char)uVar3;
}

