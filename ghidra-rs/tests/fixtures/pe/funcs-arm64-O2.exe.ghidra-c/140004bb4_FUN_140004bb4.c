
char FUN_140004bb4(char *param_1,char param_2)

{
  char cVar1;
  char cVar2;
  bool bVar3;
  
  do {
    cVar1 = *param_1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar3) {
      *param_1 = cVar1 + param_2;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return cVar1;
}

