
u16 __sqrth(u16 x)

{
  int iVar1;
  undefined6 in_register_00000018;
  u16 uVar3;
  ulonglong uVar2;
  ulonglong uVar4;
  ulonglong uVar5;
  f16 fVar6;
  ulonglong uVar7;
  
  uVar2 = CONCAT62(in_register_00000018,x);
                    /* Unresolved local var: u16 ix@[???]
                       Unresolved local var: u16 top@[???]
                       Unresolved local var: u16 m@[???]
                       Unresolved local var: u16 three@[???]
                       Unresolved local var: u16 s@[???]
                       Unresolved local var: u16 d@[???]
                       Unresolved local var: u16 d1@[???]
                       Unresolved local var: u16 d2@[???]
                       Unresolved local var: f16 y@[???] */
  uVar4 = (uVar2 & 0xffffffff) >> 10;
  if ((uVar4 - 0x1f & 0xffffffff) < 0xffffffe2) {
    if ((((uVar2 & 0xffffffff) == 0) || ((uVar2 & 0xffffffff) == 0x7c00)) ||
       ((uVar2 & 0xffffffff) == 0x8000)) goto LAB_00051e34;
    if (0x7c00 < (uVar2 & 0xffffffff)) {
      return 0x7e00;
    }
    uVar3 = __mulhf3(x,0x6400);
    uVar2 = (ulonglong)uVar3;
    uVar4 = (ulonglong)(uVar3 >> 10) - 10;
  }
  if ((uVar4 & 1) == 0) {
    uVar5 = (uVar2 & 0x7ffffff) << 5 | 0xffff8000;
  }
  else {
    uVar5 = (uVar2 & 0x7ff) << 4;
  }
  iVar1 = (int)((ulonglong)
                ((longlong)(int)((uint)uVar5 & 0xfff0) *
                (longlong)
                (int)(uint)*(ushort *)
                            (__anon_939530495 + ((uint)((uVar2 & 0xffffffff) >> 3) & 0xfe))) >> 0x10
               );
  uVar7 = (((ulonglong)
            ((longlong)
             (int)(0xc000U - (int)((ulonglong)
                                   ((longlong)iVar1 *
                                   (longlong)
                                   (int)(uint)*(ushort *)
                                               (__anon_939530495 +
                                               ((uint)((uVar2 & 0xffffffff) >> 3) & 0xfe))) >> 0x10)
                  & 0xffff) * (longlong)iVar1) >> 0x10) - 1 & 0xffffffff) >> 3 & 0x1fff;
  uVar2 = (longlong)(int)uVar7 * (longlong)(int)uVar7 + (uVar5 & 0x3ffffff) * -0x40 + uVar7;
  uVar5 = uVar7 + uVar2 + 1;
  fVar6 = (f16)(((ushort)((uVar2 & 0xffffffff) >> 0xf) & 1) + (short)uVar7 & 0x3ff |
               (short)uVar4 * 0x200 + 0x1e00U & 0xfc00);
  if ((uVar5 & 0xffff) == 0) {
    return (u16)fVar6;
  }
                    /* Unresolved local var: u16 tiny@[???]
                       Unresolved local var: f16 t@[???] */
  fVar6 = add_f16(fVar6,(f16)(((ushort)uVar5 ^ (ushort)uVar2) & 0x8000 | 1));
  uVar2 = (ulonglong)(ushort)fVar6;
LAB_00051e34:
  return (u16)uVar2;
}

