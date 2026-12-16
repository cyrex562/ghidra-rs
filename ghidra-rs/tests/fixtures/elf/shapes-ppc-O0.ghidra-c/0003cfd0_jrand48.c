
c_long jrand48(c_ushort (*xsubi) [3])

{
  ushort uVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
                    /* Unresolved local var: u48 xi@[???]
                       Unresolved local var: Random.lcg.Wrapping(u48) separate_lcg@[???]
                       Unresolved local var: u48 next_xi@[???] */
  uVar1 = (*xsubi)[2];
  uVar5 = CONCAT22((*xsubi)[1],(*xsubi)[0]);
  uVar8 = (ulonglong)DAT_000a4e2c;
  uVar6 = (ulonglong)DAT_000a4e24;
  uVar9 = (ulonglong)c_stdlib_drand48_lcg_2;
  lVar2 = (longlong)c_stdlib_drand48_lcg_1;
  lVar3 = (longlong)(int)DAT_000a4e24;
  lVar4 = (longlong)(int)DAT_000a4e24;
  lVar7 = (int)uVar5 * lVar4 + uVar8;
  (*xsubi)[0] = (c_ushort)lVar7;
  uVar6 = (uVar5 * uVar6 >> 0x20) + (int)uVar5 * lVar2 + (int)(uint)uVar1 * lVar3 + uVar9 +
          (ulonglong)CARRY8((int)uVar5 * lVar4,uVar8);
  (*xsubi)[1] = (c_ushort)((ulonglong)lVar7 >> 0x10);
  (*xsubi)[2] = (c_ushort)uVar6;
  return (uint)((uVar6 & 0xffffffff) << 0x10) | (uint)((ulonglong)lVar7 >> 0x10) & 0xffff;
}

