
i64 __mulodi4(i64 a,i64 b,c_int *overflow)

{
  int iVar1;
  uint in__r4;
  ulonglong in_r5;
  int iVar2;
  undefined4 in_register_00000030;
  uint in__r6;
  undefined4 *in__r7;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  
  *in__r7 = 0;
  uVar4 = (ulonglong)in__r4 * (ulonglong)in__r6 >> 0x20;
  iVar2 = (int)in_r5;
  uVar3 = (longlong)(int)overflow * (longlong)(int)in__r6 + uVar4;
  uVar5 = (ZEXT48(overflow) * (ulonglong)in__r6 >> 0x20) +
          (longlong)((int)overflow >> 0x1f) * (longlong)(int)in__r6 +
          (ulonglong)CARRY8((longlong)(int)overflow * (longlong)(int)in__r6,uVar4);
  iVar1 = (int)((longlong)(int)in__r4 * (longlong)iVar2) + (int)uVar3;
  uVar4 = ((ulonglong)in__r4 * (in_r5 & 0xffffffff) >> 0x20) +
          (longlong)(int)in__r4 * (longlong)(iVar2 >> 0x1f) +
          (ulonglong)CARRY8((longlong)(int)in__r4 * (longlong)iVar2,uVar3);
  lVar6 = (longlong)(iVar1 >> 0x1f);
  if ((((int)overflow < 0) && (CONCAT44(in_register_00000030,in__r6) == 0 && in_r5 == 0x80000000))
     || ((longlong)(int)overflow * (longlong)iVar2 + uVar5 + uVar4 != lVar6 ||
         ((ulonglong)((longlong)(int)overflow * (longlong)iVar2) >> 0x20) +
         (longlong)((int)uVar5 >> 0x1f) + (longlong)((int)uVar4 >> 0x1f) +
         (ulonglong)CARRY8(uVar5,uVar4) +
         (ulonglong)CARRY8((longlong)(int)overflow * (longlong)iVar2,uVar5 + uVar4) != lVar6)) {
    *in__r7 = 1;
  }
  return CONCAT44(iVar1,in__r4 * in__r6);
}

