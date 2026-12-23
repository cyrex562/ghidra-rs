
/* WARNING: Removing unreachable block (ram,0x000140003c28) */

undefined1 __aarch64_ldadd8_relax(void)

{
  char cVar1;
  bool bVar2;
  longlong in_x0;
  longlong lVar3;
  longlong *in_x1;
  
  do {
    lVar3 = *in_x1;
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar2) {
      *in_x1 = lVar3 + in_x0;
      cVar1 = ExclusiveMonitorsStatus();
    }
  } while (cVar1 != '\0');
  return (char)lVar3;
}

