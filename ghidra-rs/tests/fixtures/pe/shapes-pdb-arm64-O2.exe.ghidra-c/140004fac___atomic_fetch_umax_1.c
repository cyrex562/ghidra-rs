
uchar __atomic_fetch_umax_1(uchar *param_1,uchar param_2,int param_3)

{
  byte bVar1;
  byte bVar2;
  char cVar3;
  bool bVar4;
  
  do {
    bVar2 = *param_1;
    bVar1 = bVar2;
    if (bVar2 <= param_2) {
      bVar1 = param_2;
    }
    cVar3 = '\x01';
    bVar4 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar4) {
      *param_1 = bVar1;
      cVar3 = ExclusiveMonitorsStatus();
    }
  } while (cVar3 != '\0');
  return bVar2;
}

