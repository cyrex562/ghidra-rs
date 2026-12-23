
/* WARNING: Removing unreachable block (ram,0x0001400041c8) */

undefined1 __aarch64_ldadd2_acq_rel(void)

{
  short sVar1;
  char cVar2;
  bool bVar3;
  short in_w0;
  short *in_x1;
  
  do {
    sVar1 = *in_x1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar3) {
      *in_x1 = sVar1 + in_w0;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)sVar1;
}

