
f16 __powihf2(f16 a,i32 b)

{
  uint uVar1;
  u16 uVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  int iVar6;
  float fVar7;
  undefined2 in_register_00000302;
  
  fVar3 = (float)CONCAT22(in_register_00000302,a);
                    /* Unresolved local var: f16 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: bool is_recip@[???]
                       Unresolved local var: f16 r@[???] */
  fVar7 = fVar3;
  if ((b & 1U) == 0) {
    fVar7 = 2.15239e-41;
  }
  if (2 < b + 1U) {
    iVar6 = b;
    do {
      fVar3 = (float)__aeabi_h2f(SUB42(fVar3,0));
      fVar4 = (float)__aeabi_h2f(SUB42(fVar7,0));
      uVar2 = __aeabi_f2h((u32)(fVar3 * fVar3));
      fVar3 = (float)(uint)uVar2;
      fVar5 = (float)__aeabi_h2f(uVar2);
      uVar2 = __aeabi_f2h((u32)(fVar4 * fVar5));
      uVar1 = iVar6 / 2;
      if ((uVar1 & 1) != 0) {
        fVar7 = (float)(uint)uVar2;
      }
      iVar6 = iVar6 / 2;
    } while (2 < uVar1 + 1);
  }
  fVar3 = (float)__aeabi_h2f(SUB42(fVar7,0));
  uVar2 = __aeabi_f2h((u32)(1.0 / fVar3));
  fVar3 = (float)(uint)uVar2;
  if (-1 < b) {
    fVar3 = fVar7;
  }
  return (f16)fVar3;
}

