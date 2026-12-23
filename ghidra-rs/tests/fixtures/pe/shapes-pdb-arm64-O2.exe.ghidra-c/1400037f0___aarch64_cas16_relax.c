
/* WARNING: Removing unreachable block (ram,0x0001400037f8) */

undefined1 __aarch64_cas16_relax(void)

{
  longlong lVar1;
  char cVar2;
  bool bVar3;
  longlong in_x0;
  longlong in_x1;
  longlong in_x2;
  longlong in_x3;
  longlong *in_x4;
  
  do {
    lVar1 = *in_x4;
    if (lVar1 != in_x0 || in_x4[1] != in_x1) break;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x4,0x10);
    if (bVar3) {
      *in_x4 = in_x2;
      in_x4[1] = in_x3;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)lVar1;
}

