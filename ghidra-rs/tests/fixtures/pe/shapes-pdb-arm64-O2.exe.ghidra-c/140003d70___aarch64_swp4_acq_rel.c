
/* WARNING: Removing unreachable block (ram,0x000140003d78) */

undefined1 __aarch64_swp4_acq_rel(void)

{
  undefined4 uVar1;
  char cVar2;
  bool bVar3;
  undefined4 in_w0;
  undefined4 *in_x1;
  
  do {
    uVar1 = *in_x1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar3) {
      *in_x1 = in_w0;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)uVar1;
}

