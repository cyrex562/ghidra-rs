
/* WARNING: Removing unreachable block (ram,0x000140003898) */

undefined1 __aarch64_ldclr8_acq_rel(void)

{
  char cVar1;
  bool bVar2;
  ulonglong in_x0;
  ulonglong uVar3;
  ulonglong *in_x1;
  
  do {
    uVar3 = *in_x1;
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar2) {
      *in_x1 = uVar3 & (in_x0 ^ 0xffffffffffffffff);
      cVar1 = ExclusiveMonitorsStatus();
    }
  } while (cVar1 != '\0');
  return (char)uVar3;
}

