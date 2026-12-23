
/* WARNING: Removing unreachable block (ram,0x0001400046a8) */

char __aarch64_cas1_acq_rel(void)

{
  char cVar1;
  char cVar2;
  bool bVar3;
  char in_w0;
  char in_w1;
  char *in_x2;
  
  do {
    cVar1 = *in_x2;
    if (cVar1 != in_w0) {
      return cVar1;
    }
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x2,0x10);
    if (bVar3) {
      *in_x2 = in_w1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return cVar1;
}

