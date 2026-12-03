
/* WARNING: Unknown calling convention */

void __extendhfxf2(f16 a)

{
  undefined4 *in_r0;
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = (uint)(ushort)a;
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u16 a_abs@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar2 = uVar3 & 0x7fff;
  if ((uVar2 - 0x400 & 0xffff) >> 0xb < 0xf) {
    uVar3 = uVar3 << 0x15 | 0x80000000;
    uVar1 = (short)(uVar2 >> 10) + 0x3ff0;
  }
  else if (uVar2 < 0x7c00) {
    if (ABS(a) == FLOAT_UNKNOWN) {
      uVar3 = 0;
      uVar1 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      uVar4 = LZCOUNT(uVar2 << 0x10) + 0x1bU & 0x1f;
      uVar3 = uVar2 << uVar4 + 0x15 | 0x80000000;
      uVar1 = (ushort)(uVar2 >> (10 - uVar4 & 0xff)) ^ 1 | 0x3ff1U - (short)uVar4;
    }
  }
  else {
    uVar3 = uVar3 << 0x15 | 0x80000000;
    uVar1 = 0x7fff;
  }
  *in_r0 = 0;
  in_r0[1] = uVar3;
  *(ushort *)(in_r0 + 2) = uVar1 | (ushort)a & 0x8000;
  return;
}

