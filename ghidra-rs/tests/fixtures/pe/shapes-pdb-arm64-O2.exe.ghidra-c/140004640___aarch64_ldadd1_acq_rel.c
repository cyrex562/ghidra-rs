
/* WARNING: Removing unreachable block (ram,0x000140004648) */

char __aarch64_ldadd1_acq_rel(void)

{
  char cVar1;
  char cVar2;
  bool bVar3;
  char in_w0;
  char *in_x1;
  
  do {
    cVar1 = *in_x1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar3) {
      *in_x1 = cVar1 + in_w0;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return cVar1;
}

