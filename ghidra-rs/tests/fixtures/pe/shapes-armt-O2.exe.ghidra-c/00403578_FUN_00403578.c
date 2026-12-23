
void FUN_00403578(uint param_1,uint param_2,uint param_3,uint param_4,int *param_5)

{
  uint uVar1;
  longlong lVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined8 uVar6;
  
  uVar1 = (int)param_2 >> 0x1f;
  uVar3 = (int)param_4 >> 0x1f;
  uVar6 = FUN_00403268((param_1 ^ uVar1) - uVar1,
                       ((param_2 ^ uVar1) - uVar1) - (uint)((param_1 ^ uVar1) < uVar1),
                       (param_3 ^ uVar3) - uVar3,
                       ((param_4 ^ uVar3) - uVar3) - (uint)((param_3 ^ uVar3) < uVar3),(uint *)0x0);
  uVar1 = (int)(param_4 ^ param_2) >> 0x1f;
  uVar3 = (uint)uVar6 ^ uVar1;
  uVar4 = uVar3 - uVar1;
  lVar2 = (ulonglong)uVar4 * (ulonglong)param_3;
  uVar5 = (uint)lVar2;
  *param_5 = param_1 - uVar5;
  param_5[1] = (param_2 -
               (((((uint)((ulonglong)uVar6 >> 0x20) ^ uVar1) - uVar1) - (uint)(uVar3 < uVar1)) *
                param_3 + uVar4 * param_4 + (int)((ulonglong)lVar2 >> 0x20))) -
               (uint)(param_1 < uVar5);
  return;
}

