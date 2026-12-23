
/* WARNING: Removing unreachable block (ram,0x000140004198) */

undefined1 __aarch64_ldclr2_acq_rel(void)

{
  ushort uVar1;
  char cVar2;
  bool bVar3;
  ushort in_w0;
  ushort *in_x1;
  
  do {
    uVar1 = *in_x1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar3) {
      *in_x1 = uVar1 & (in_w0 ^ 0xffff);
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)uVar1;
}

