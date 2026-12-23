
undefined1  [16]
FUN_140004bdc(undefined1 (*param_1) [16],undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  char cVar2;
  bool bVar3;
  undefined1 auVar4 [16];
  longlong lVar5;
  
  plVar1 = (longlong *)(&DAT_14002f140 + ((ulonglong)param_1 & 0x1f0) * 8);
  do {
    lVar5 = *plVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar3) {
      *plVar1 = 1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || lVar5 != 0);
  auVar4 = *param_1;
  *(undefined8 *)*param_1 = param_3;
  *(undefined8 *)(*param_1 + 8) = param_4;
  *plVar1 = 0;
  return auVar4;
}

