
/* WARNING: Removing unreachable block (ram,0x000140004558) */

undefined1 __aarch64_swp2_relax(void)

{
  undefined2 uVar1;
  char cVar2;
  bool bVar3;
  undefined2 in_w0;
  undefined2 *in_x1;
  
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

