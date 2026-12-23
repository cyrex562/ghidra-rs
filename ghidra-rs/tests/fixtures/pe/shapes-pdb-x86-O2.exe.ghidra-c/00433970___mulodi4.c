
long64 __cdecl __mulodi4(long64 param_1,long64 param_2,int *param_3)

{
  longlong lVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
  lVar1 = (param_1 & 0xffffffffU) * (param_2 & 0xffffffffU);
  lVar2 = (ulonglong)param_1._4_4_ * (param_2 & 0xffffffffU) +
          CONCAT44(((int)param_1._4_4_ >> 0x1f) * (int)param_2,(int)((ulonglong)lVar1 >> 0x20));
  uVar5 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar2 = (param_1 & 0xffffffffU) * (ulonglong)param_2._4_4_ +
          CONCAT44(((int)param_2._4_4_ >> 0x1f) * (int)param_1,(int)lVar2);
  iVar3 = (int)lVar2;
  uVar6 = (uint)((ulonglong)lVar2 >> 0x20);
  iVar4 = iVar3 >> 0x1f;
  *param_3 = 0;
  if ((param_1 < 0 && param_2 == -0x8000000000000000) ||
     ((longlong)(int)param_1._4_4_ * (longlong)(int)param_2._4_4_ +
      CONCAT44(((int)uVar6 >> 0x1f) + ((int)uVar5 >> 0x1f) + (uint)CARRY4(uVar6,uVar5),uVar6 + uVar5
              ) != CONCAT44(iVar4,iVar4))) {
    *param_3 = 1;
  }
  return CONCAT44(iVar3,(int)lVar1);
}

