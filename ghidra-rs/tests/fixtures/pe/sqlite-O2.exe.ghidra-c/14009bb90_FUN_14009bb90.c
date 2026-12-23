
undefined8 FUN_14009bb90(undefined8 *param_1,byte *param_2)

{
  int *piVar1;
  byte *pbVar2;
  ulonglong *puVar3;
  char cVar4;
  undefined7 extraout_var;
  undefined8 *puVar5;
  undefined8 uVar6;
  int *piVar7;
  longlong lVar8;
  
  piVar1 = (int *)param_1[5];
  if (0 < *piVar1) {
    piVar7 = piVar1 + 2;
    lVar8 = 0;
    do {
      pbVar2 = *(byte **)piVar7;
      cVar4 = FUN_14007c680((longlong *)0x0,param_2,pbVar2,0xffffffff);
      if ((uint)CONCAT71(extraout_var,cVar4) < 2) {
        puVar3 = (ulonglong *)*param_1;
        puVar5 = FUN_140055ee0(puVar3,pbVar2);
        if (((puVar5 == (undefined8 *)0x0) &&
            (puVar5 = *(undefined8 **)(*puVar3 + 0x10), puVar5 == (undefined8 *)0x0)) ||
           ((code *)puVar5[3] == FUN_14009ba00)) {
          return 1;
        }
      }
      lVar8 = lVar8 + 1;
      piVar7 = piVar7 + 8;
    } while (lVar8 < *piVar1);
  }
  if ((param_2[5] & 8) == 0) {
    uVar6 = FUN_14007bef0((longlong)param_1,(char *)param_2);
    return uVar6;
  }
  *(undefined2 *)((longlong)param_1 + 0x24) = 0;
  return 2;
}

