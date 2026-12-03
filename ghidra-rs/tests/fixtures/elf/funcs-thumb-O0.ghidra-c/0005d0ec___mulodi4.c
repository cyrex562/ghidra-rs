
i64 __mulodi4(i64 a,i64 b,c_int *overflow)

{
  int iVar1;
  longlong lVar2;
  ulonglong uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  uVar6 = (uint)((ulonglong)b >> 0x20);
  uVar4 = (uint)((ulonglong)a >> 0x20);
  uVar3 = (b & 0xffffffffU) * (a & 0xffffffffU);
  *overflow = 0;
  lVar2 = (b & 0xffffffffU) * (ulonglong)uVar4 +
          ((ulonglong)(uint)(((int)uVar4 >> 0x1f) * (int)b) << 0x20 | uVar3 >> 0x20);
  uVar8 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar2 = (ulonglong)uVar6 * (a & 0xffffffffU) + CONCAT44((int)a * ((int)uVar6 >> 0x1f),(int)lVar2);
  iVar5 = (int)lVar2;
  uVar7 = (uint)((ulonglong)lVar2 >> 0x20);
  iVar1 = iVar5 >> 0x1f;
  if (((0x7fffffffffffffff < (ulonglong)a) && (b == -0x8000000000000000)) ||
     ((longlong)(int)uVar6 * (longlong)(int)uVar4 +
      CONCAT44(((int)uVar8 >> 0x1f) + ((int)uVar7 >> 0x1f) + (uint)CARRY4(uVar8,uVar7),uVar8 + uVar7
              ) != CONCAT44(iVar1,iVar1))) {
    *overflow = 1;
  }
  return CONCAT44(iVar5,(int)uVar3);
}

