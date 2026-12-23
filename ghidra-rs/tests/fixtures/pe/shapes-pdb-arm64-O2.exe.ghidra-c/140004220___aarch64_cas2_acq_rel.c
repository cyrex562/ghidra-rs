
/* WARNING: Removing unreachable block (ram,0x000140004228) */

undefined1 __aarch64_cas2_acq_rel(void)

{
  short sVar1;
  char cVar2;
  bool bVar3;
  short in_w0;
  short in_w1;
  short *in_x2;
  
  do {
    sVar1 = *in_x2;
    if (sVar1 != in_w0) break;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x2,0x10);
    if (bVar3) {
      *in_x2 = in_w1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)sVar1;
}

