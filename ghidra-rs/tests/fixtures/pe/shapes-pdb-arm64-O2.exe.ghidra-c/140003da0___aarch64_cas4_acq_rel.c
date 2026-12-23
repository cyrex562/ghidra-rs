
/* WARNING: Removing unreachable block (ram,0x000140003da8) */

undefined1 __aarch64_cas4_acq_rel(void)

{
  int iVar1;
  char cVar2;
  bool bVar3;
  int in_w0;
  int in_w1;
  int *in_x2;
  
  do {
    iVar1 = *in_x2;
    if (iVar1 != in_w0) break;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x2,0x10);
    if (bVar3) {
      *in_x2 = in_w1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)iVar1;
}

