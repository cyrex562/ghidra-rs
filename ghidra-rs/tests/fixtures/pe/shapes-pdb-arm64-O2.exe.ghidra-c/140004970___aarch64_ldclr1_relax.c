
/* WARNING: Removing unreachable block (ram,0x000140004978) */

byte __aarch64_ldclr1_relax(void)

{
  byte bVar1;
  char cVar2;
  bool bVar3;
  byte in_w0;
  byte *in_x1;
  
  do {
    bVar1 = *in_x1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar3) {
      *in_x1 = bVar1 & (in_w0 ^ 0xff);
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return bVar1;
}

