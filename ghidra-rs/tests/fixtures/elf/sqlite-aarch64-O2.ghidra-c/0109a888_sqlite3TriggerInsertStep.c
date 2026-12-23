
long sqlite3TriggerInsertStep
               (undefined8 *param_1,undefined8 param_2,undefined8 param_3,long param_4,
               undefined1 param_5,undefined8 *param_6,undefined8 param_7,undefined8 param_8)

{
  char *pcVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  uint *puVar5;
  byte *pbVar6;
  undefined8 uVar7;
  
  uVar7 = *param_1;
  lVar2 = triggerStepAllocate(param_1,0x7e,param_2,param_7,param_8);
  if (lVar2 == 0) {
    sqlite3IdListDelete(uVar7,param_3);
    if (param_6 != (undefined8 *)0x0) {
      upsertDelete(uVar7,param_6);
    }
  }
  else {
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      lVar3 = sqlite3SelectDup(uVar7,param_4,1);
    }
    else {
      lVar3 = param_4;
      param_4 = 0;
    }
    *(long *)(lVar2 + 0x10) = lVar3;
    *(undefined8 *)(lVar2 + 0x38) = param_3;
    *(undefined8 **)(lVar2 + 0x40) = param_6;
    *(undefined1 *)(lVar2 + 1) = param_5;
    if ((param_6 != (undefined8 *)0x0) && (puVar5 = (uint *)*param_6, puVar5 != (uint *)0x0)) {
      pbVar6 = (byte *)((long)puVar5 + 0x19);
      uVar4 = (ulong)*puVar5;
      if (0 < (int)*puVar5) {
        do {
          if ((*pbVar6 >> 5 & 1) != 0) {
            pcVar1 = "FIRST";
            if (pbVar6[-1] != 3 && pbVar6[-1] != 0) {
              pcVar1 = "LAST";
            }
            sqlite3ErrorMsg(param_1,"unsupported use of NULLS %s",pcVar1);
            break;
          }
          uVar4 = uVar4 - 1;
          pbVar6 = pbVar6 + 0x18;
        } while (uVar4 != 0);
      }
    }
  }
  if (param_4 != 0) {
    clearSelect(uVar7,param_4,1);
  }
  return lVar2;
}

