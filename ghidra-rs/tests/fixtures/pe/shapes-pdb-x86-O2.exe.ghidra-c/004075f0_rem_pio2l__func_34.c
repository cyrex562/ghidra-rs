
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int __cdecl rem_pio2l__func_34(float10 param_1,float10 (*param_2) [2])

{
  double *pdVar1;
  int iVar2;
  uint uVar3;
  __const_f64 _Var4;
  __f64 _Var5;
  uint uVar6;
  uint uVar7;
  float10 *in_ECX;
  uint uVar8;
  undefined2 in_FPUControlWord;
  float10 fVar9;
  float10 fVar10;
  float10 fVar11;
  float10 fVar12;
  float10 fVar13;
  float10 extraout_ST0;
  undefined2 in_stack_ffffff2e;
  uint in_stack_ffffff30;
  undefined2 in_stack_ffffff34;
  undefined4 in_stack_ffffff38;
  undefined2 uVar14;
  uint in_stack_ffffff3c;
  float10 *local_a0;
  uint uStack_9c;
  short sStack_98;
  uint uStack_8c;
  ushort uStack_88;
  double local_78 [4];
  double local_58;
  ushort uStack_48;
  ushort uStack_38;
  double local_28;
  double local_20;
  
  uVar14 = (undefined2)((uint)in_stack_ffffff38 >> 0x10);
  uStack_88 = (ushort)((unkuint10)param_1 >> 0x40);
  uStack_8c = (uint)((unkuint10)param_1 >> 0x20);
  uVar8 = uStack_88 & 0x7fff;
  if (0x4017 < uVar8 && (uint)((uStack_8c & 0xffff0000) < 0xc90f0000) <= uVar8 - 0x4018) {
    if (uVar8 == 0x7fff) {
      *in_ECX = param_1 - param_1;
      *(float10 *)((int)in_ECX + 0xc) = param_1 - param_1;
      return 0;
    }
    fVar11 = ABS(param_1);
    sStack_98 = (short)((unkuint10)fVar11 >> 0x40);
    local_a0 = SUB104(fVar11,0);
    uStack_9c = (uint)((unkuint10)fVar11 >> 0x20);
    if (sStack_98 == 0x7fff) {
      uVar6 = uStack_9c;
    }
    else {
      uVar6 = in_stack_ffffff30;
      if ((sStack_98 == 0) && (uVar6 = uStack_9c, local_a0 != (float10 *)0x0 || uStack_9c != 0)) {
        uVar7 = uStack_9c >> 0x10;
        uVar6 = uStack_9c << 0x10 | (uint)local_a0 >> 0x10;
        iVar2 = 0x1f;
        if (uVar7 != 0) {
          for (; uVar7 >> iVar2 == 0; iVar2 = iVar2 + -1) {
          }
        }
        iVar2 = 0x1f;
        if (uVar6 != 0) {
          for (; uVar6 >> iVar2 == 0; iVar2 = iVar2 + -1) {
          }
        }
        uVar3 = 0x1f;
        if ((int)local_a0 << 0x10 != 0) {
          for (; (uint)((int)local_a0 << 0x10) >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        in_stack_ffffff3c = uVar3 ^ 0x1f;
        uVar6 = uVar6 | uVar7;
      }
    }
    ldexp__func_37(local_a0,(float10)CONCAT28(in_stack_ffffff34,
                                              CONCAT44(uVar6,CONCAT22(in_stack_ffffff2e,sStack_98)))
                   ,in_stack_ffffff3c);
    local_78[2] = (double)(int)ROUND(extraout_ST0);
    fVar11 = (extraout_ST0 - (float10)(int)ROUND(extraout_ST0)) * (float10)16777216.0;
    iVar2 = (int)ROUND(fVar11);
    local_78[3] = (double)iVar2;
    uVar7 = 4;
    local_58 = (double)((fVar11 - (float10)iVar2) * (float10)16777216.0);
    do {
      pdVar1 = local_78 + uVar7;
      uVar7 = uVar7 - 1;
    } while (*pdVar1 == 0.0);
    _Var4.len = uVar7;
    _Var4.ptr = (double *)(uVar8 - 0x4016);
    _Var5.len = uVar6;
    _Var5.ptr = (double *)0x2;
    uVar6 = rem_pio2_large(_Var4,_Var5,CONCAT22(in_FPUControlWord,in_stack_ffffff34),
                           CONCAT22(uVar14,in_FPUControlWord),in_stack_ffffff3c);
    fVar11 = (float10)(local_20 + local_28);
    local_20 = local_20 - ((local_20 + local_28) - local_28);
    if (((int)(short)uStack_88 & 0x80000000U) == 0) {
      *in_ECX = fVar11;
      fVar11 = (float10)local_20;
    }
    else {
      uVar6 = -uVar6;
      *in_ECX = -fVar11;
      fVar11 = -(float10)local_20;
    }
    goto LAB_00407958;
  }
  fVar9 = _DAT_004375e4 * param_1 + (float10)1.3835058e+19 + (float10)-1.3835058e+19;
  uVar6 = (int)ROUND(fVar9) & 0x7fffffff;
  fVar10 = fVar9 * (float10)-1.5707963267959713 + param_1;
  fVar11 = _DAT_00437600 * fVar9;
  if (fVar10 - fVar11 < _DAT_0043760c) {
    uVar6 = uVar6 - 1;
    fVar11 = -(float10)1;
LAB_00407977:
    fVar9 = fVar11 + fVar9;
    fVar10 = fVar9 * (float10)-1.5707963267959713 + param_1;
    fVar11 = _DAT_00437600 * fVar9;
  }
  else if (_DAT_00437618 < fVar10 - fVar11) {
    uVar6 = uVar6 + 1;
    fVar11 = (float10)1;
    goto LAB_00407977;
  }
  fVar12 = fVar10 - fVar11;
  uStack_38 = (ushort)((unkuint10)fVar12 >> 0x40);
  *in_ECX = fVar12;
  if (0x16 < (int)(uVar8 - (uStack_38 & 0x7fff))) {
    fVar13 = fVar10 - fVar9 * (float10)-1.074634655497831e-12;
    fVar11 = _DAT_00437630 * fVar9 - ((fVar10 - fVar13) - fVar9 * (float10)-1.074634655497831e-12);
    fVar12 = fVar13 - fVar11;
    uStack_48 = (ushort)((unkuint10)fVar12 >> 0x40);
    *in_ECX = fVar12;
    fVar10 = fVar13;
    if (0x3d < (int)(uVar8 - (uStack_48 & 0x7fff))) {
      fVar10 = fVar13 - fVar9 * (float10)6.368317163513703e-25;
      fVar11 = _DAT_00437648 * fVar9 - ((fVar13 - fVar10) - fVar9 * (float10)6.368317163513703e-25);
      fVar12 = fVar10 - fVar11;
      *in_ECX = fVar12;
    }
  }
  fVar11 = (fVar10 - fVar12) - fVar11;
LAB_00407958:
  *(float10 *)((int)in_ECX + 0xc) = fVar11;
                    /* WARNING: Read-only address (ram,0x004375e4) is written */
                    /* WARNING: Read-only address (ram,0x00437600) is written */
                    /* WARNING: Read-only address (ram,0x0043760c) is written */
                    /* WARNING: Read-only address (ram,0x00437618) is written */
                    /* WARNING: Read-only address (ram,0x00437630) is written */
                    /* WARNING: Read-only address (ram,0x00437648) is written */
  return uVar6;
}

