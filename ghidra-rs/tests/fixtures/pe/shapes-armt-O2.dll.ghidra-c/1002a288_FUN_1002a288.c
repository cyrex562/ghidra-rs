
undefined4 FUN_1002a288(uint param_1,uint param_2,uint param_3,uint param_4,undefined4 *param_5)

{
  int iVar1;
  longlong lVar2;
  uint uVar3;
  uint uVar4;
  
  *param_5 = 0;
  lVar2 = (ulonglong)param_2 * (ulonglong)param_3 +
          ((ulonglong)(param_3 * ((int)param_2 >> 0x1f)) << 0x20 |
          (ulonglong)param_1 * (ulonglong)param_3 >> 0x20);
  uVar4 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar2 = (ulonglong)param_1 * (ulonglong)param_4 +
          CONCAT44(param_1 * ((int)param_4 >> 0x1f),(int)lVar2);
  uVar3 = (uint)((ulonglong)lVar2 >> 0x20);
  iVar1 = (int)lVar2 >> 0x1f;
  if (((0x7fffffff < param_2) && (param_3 == 0 && param_4 == 0x80000000)) ||
     ((longlong)(int)param_2 * (longlong)(int)param_4 +
      CONCAT44(((int)uVar4 >> 0x1f) + ((int)uVar3 >> 0x1f) + (uint)CARRY4(uVar4,uVar3),uVar4 + uVar3
              ) != CONCAT44(iVar1,iVar1))) {
    *param_5 = 1;
  }
  return (int)((ulonglong)param_1 * (ulonglong)param_3);
}

