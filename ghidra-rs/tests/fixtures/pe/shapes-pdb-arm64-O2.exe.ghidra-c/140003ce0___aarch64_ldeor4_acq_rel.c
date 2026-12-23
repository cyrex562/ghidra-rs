
/* WARNING: Removing unreachable block (ram,0x000140003ce8) */

undefined1 __aarch64_ldeor4_acq_rel(void)

{
  uint uVar1;
  char cVar2;
  bool bVar3;
  uint in_w0;
  uint *in_x1;
  
  do {
    uVar1 = *in_x1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar3) {
      *in_x1 = uVar1 ^ in_w0;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)uVar1;
}

