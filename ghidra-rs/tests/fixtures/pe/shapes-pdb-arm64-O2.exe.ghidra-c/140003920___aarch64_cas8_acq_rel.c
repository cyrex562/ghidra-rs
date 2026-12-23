
/* WARNING: Removing unreachable block (ram,0x000140003928) */

undefined1 __aarch64_cas8_acq_rel(void)

{
  char cVar1;
  bool bVar2;
  longlong in_x0;
  longlong lVar3;
  longlong in_x1;
  longlong *in_x2;
  
  do {
    lVar3 = *in_x2;
    if (lVar3 != in_x0) break;
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(in_x2,0x10);
    if (bVar2) {
      *in_x2 = in_x1;
      cVar1 = ExclusiveMonitorsStatus();
    }
  } while (cVar1 != '\0');
  return (char)lVar3;
}

