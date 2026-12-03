
/* WARNING: Unknown calling convention */

void __extenddfxf2(f64 a)

{
  int *in_r0;
  ushort uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar6 = SUB84(a,0);
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a_abs@[???] */
  uVar3 = (uint)((ulonglong)a >> 0x20) & 0x7fffffff;
  if (uVar3 - 0x100000 < 0x7fe00000) {
    iVar2 = (int)((longlong)a << 0xb);
    uVar1 = (ushort)(uVar3 >> 0x14) + 0x3c00;
    uVar3 = (uint)((ulonglong)((longlong)a << 0xb) >> 0x20) | 0x80000000;
  }
  else if (uVar3 < 0x7ff00000) {
    if (uVar6 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
      iVar2 = 0;
      uVar3 = 0;
      uVar1 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      iVar2 = LZCOUNT(uVar6) + 0x20;
      if (((ulonglong)a & 0x7fffffff00000000) != 0) {
        iVar2 = LZCOUNT(uVar3);
      }
      uVar4 = iVar2 + 0x75U & 0x7f;
      uVar5 = 0x34 - uVar4;
      uVar1 = (ushort)(uVar6 >> (uVar5 & 0xff)) |
              (ushort)(uVar3 << (0x20 - (uVar5 & 0xffff) & 0xff));
      uVar5 = (uVar5 & 0xffff) - 0x20;
      if (-1 < (int)uVar5) {
        uVar1 = (ushort)(uVar3 >> (uVar5 & 0xff));
      }
      uVar5 = uVar4 - 0x15;
      iVar2 = uVar6 << uVar4 + 0xb;
      uVar1 = uVar1 ^ 1 | 0x3c01U - (short)uVar4;
      uVar3 = uVar6 >> (0x15 - uVar4 & 0xff) | uVar3 << uVar4 + 0xb;
      if (-1 < (int)uVar5) {
        uVar3 = uVar6 << (uVar5 & 0xff);
      }
      uVar3 = uVar3 | 0x80000000;
      if (-1 < (int)uVar5) {
        iVar2 = 0;
      }
    }
  }
  else {
    iVar2 = (int)((longlong)a << 0xb);
    uVar3 = (uint)((ulonglong)((longlong)a << 0xb) >> 0x20) | 0x80000000;
    uVar1 = 0x7fff;
  }
  *in_r0 = iVar2;
  in_r0[1] = uVar3;
  if (0x7fffffffffffffff < (ulonglong)a) {
    uVar1 = uVar1 | 0x8000;
  }
  *(ushort *)(in_r0 + 2) = uVar1;
  return;
}

