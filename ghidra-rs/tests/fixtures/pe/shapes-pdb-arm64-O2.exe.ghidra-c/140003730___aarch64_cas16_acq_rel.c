
/* WARNING: Removing unreachable block (ram,0x000140003738) */

undefined1 __aarch64_cas16_acq_rel(void)

{
  longlong lVar1;
  char cVar2;
  bool bVar3;
  longlong in_x0;
  longlong in_x1;
  longlong in_x2;
  undefined8 in_x3;
  longlong *in_x4;
  
  do {
    lVar1 = *in_x4;
    if (lVar1 != in_x0 || in_x4[1] != in_x1) break;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x4,0x10);
    if (bVar3) {
      *in_x4 = in_x2;
      *(undefined8 *)((longlong)in_x4 + 4) = in_x3;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)lVar1;
}

