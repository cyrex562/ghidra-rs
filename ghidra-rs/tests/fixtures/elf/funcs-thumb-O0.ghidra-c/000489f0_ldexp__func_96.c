
f16 ldexp__func_96(i32 n,f16 x)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  float fVar5;
  float fVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  undefined2 in_register_00000302;
  float fVar10;
  
                    /* Unresolved local var: u16 mantissa_mask@[???]
                       Unresolved local var: u16 repr@[???]
                       Unresolved local var: i32 exponent@[???] */
  fVar10 = (float)CONCAT22(in_register_00000302,x);
  fVar5 = (float)__aeabi_h2f((u16)x);
  fVar6 = fVar10;
                    /* Unresolved local var: u16 remove_sign@[???] */
  if ((NAN(fVar5)) || (0x7bff < (ushort)ABS(x))) goto LAB_00048b3c;
  fVar6 = (float)((ushort)x & 0x8000);
  uVar7 = ((ushort)x & 0x7fff) >> 10;
  if (uVar7 == 0) {
    uVar7 = 5 - (LZCOUNT(((ushort)x & 0x7fff) << 1) - 0x10U & 0xffff);
  }
  if (n < 0) {
    if (n <= (int)-uVar7) {
                    /* Unresolved local var: u16 result@[???]
                       Unresolved local var: u4 shift@[???]
                       Unresolved local var: bool exact_tie@[???] */
      if ((int)(-10 - uVar7) <= n) {
        uVar9 = (ushort)x & 0x3ff;
        iVar8 = 1 - (n + uVar7);
        if (0 < (int)uVar7) {
          uVar9 = uVar9 | 0x400;
        }
        if (-n < iVar8) {
          iVar8 = -n;
        }
        uVar7 = iVar8 - 1U & 0xf;
        bVar2 = SUB21(x,0);
        bVar3 = (byte)((ushort)x >> 8);
        bVar4 = (byte)in_register_00000302;
        bVar1 = (byte)((ushort)in_register_00000302 >> 8);
        return (f16)(float)(~(uint)(LZCOUNT((uint)(byte)((((((((char)((ushort)x & 0x101) << 1 |
                                                              bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                                             << 1 | bVar2 >> 3 & 1) << 1 |
                                                           bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) <<
                                                          1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                                            0x18 | (uint)(byte)((((((((char)(((ushort)x & 0x101) >>
                                                                            8) << 1 | bVar3 >> 1 & 1
                                                                     ) << 1 | bVar3 >> 2 & 1) << 1 |
                                                                   bVar3 >> 3 & 1) << 1 |
                                                                  bVar3 >> 4 & 1) << 1 |
                                                                 bVar3 >> 5 & 1) << 1 |
                                                                bVar3 >> 6 & 1) << 1 | bVar3 >> 7)
                                                   << 0x10 |
                                            (uint)(byte)(((((((bVar4 >> 1 & 1 | 2) << 1 |
                                                             bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1)
                                                            << 1 | bVar4 >> 4 & 1) << 1 |
                                                          bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) <<
                                                         1 | bVar4 >> 7) << 8 |
                                            (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) <<
                                                              1 | bVar1 >> 2 & 1) << 1 |
                                                            bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1)
                                                           << 1 | bVar1 >> 5 & 1) << 1 |
                                                         bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) ==
                                   uVar7) & (uVar9 >> uVar7) + 1 >> 1 | (uint)fVar10 & 0xffff8000);
      }
      goto LAB_00048b3c;
    }
  }
  else {
    if ((int)(0x1e - uVar7) < n) {
      return (f16)(float)((uint)fVar10 & 0xffff8000 | 0x7c00);
    }
    if ((int)(uVar7 + n) < 1) {
      fVar6 = (float)((uint)fVar6 | (int)fVar10 << (n & 0xffU));
      goto LAB_00048b3c;
    }
    if ((int)uVar7 < 1) {
                    /* Unresolved local var: u16 result@[???] */
      fVar6 = (float)((int)fVar10 << (1 - uVar7 & 0xff) & 0x3ffU | (uVar7 + n) * 0x400 | (uint)fVar6
                     );
      goto LAB_00048b3c;
    }
  }
  fVar6 = (float)((int)fVar10 + n * 0x400);
LAB_00048b3c:
  return (f16)fVar6;
}

