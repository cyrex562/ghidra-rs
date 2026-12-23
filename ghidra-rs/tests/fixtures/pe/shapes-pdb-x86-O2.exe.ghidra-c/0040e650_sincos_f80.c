
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 __cdecl sincos_f80(struct___f80__f80__ *param_1,float10 param_2)

{
  ushort uVar1;
  uint uVar2;
  float10 *in_ECX;
  float10 fVar3;
  float10 fVar4;
  float10 fVar5;
  float10 fVar6;
  undefined4 in_stack_00000008;
  float10 (*in_stack_ffffff80) [2];
  float10 local_34;
  float10 local_28;
  
  fVar3 = (float10)CONCAT28(param_2._0_2_,CONCAT44(in_stack_00000008,param_1));
  uVar1 = param_2._0_2_ & 0x7fff;
  if (uVar1 == 0x7fff) {
    fVar3 = fVar3 - fVar3;
    *in_ECX = fVar3;
LAB_0040e87b:
    *(float10 *)((int)in_ECX + 0xc) = fVar3;
    return (char)uVar1;
  }
  if (ABS(fVar3) < _DAT_00437a80) {
    if (uVar1 < 0x3fbf) {
      if (uVar1 == 0) {
        uVar1 = 0xffc0;
      }
      *in_ECX = fVar3;
      fVar6 = (float10)1;
    }
    else {
      fVar5 = fVar3 * fVar3;
      *in_ECX = (_DAT_00437b14 +
                ((((((fVar5 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13) *
                     fVar5 + (float10)1.605900659885421e-10) * fVar5 +
                   (float10)-2.5052108218074604e-08) * fVar5 + (float10)2.755731922359749e-06) *
                  fVar5 + (float10)-0.00019841269841269427) * fVar5 + (float10)0.008333333333333333)
                * fVar5) * fVar3 * fVar5 + fVar3;
      fVar6 = (float10)1 - fVar5 * (float10)0.5;
      fVar3 = (float10)0;
      if ((param_2._0_2_ & 0x8000) != 0) {
        fVar3 = -(float10)0;
      }
      fVar3 = (fVar5 * (_DAT_00437b08 +
                       (((((fVar5 * (float10)4.738303947643647e-14 +
                           (float10)-1.1470297442401303e-11) * fVar5 +
                          (float10)2.087675440040728e-09) * fVar5 + (float10)-2.755731921550712e-07)
                         * fVar5 + (float10)2.4801587301571716e-05) * fVar5 +
                       (float10)-0.0013888888888888874) * fVar5) * fVar5 - fVar3) +
              (((float10)1 - fVar6) - fVar5 * (float10)0.5);
    }
    fVar3 = fVar6 + fVar3;
    goto LAB_0040e87b;
  }
  uVar2 = rem_pio2l__func_34(fVar3,in_stack_ffffff80);
  fVar3 = local_34 * local_34;
  fVar4 = (float10)0.5 * fVar3;
  fVar6 = (float10)1 - fVar4;
  fVar5 = local_34 -
          (_DAT_00437acc * local_34 * fVar3 +
          ((local_28 * (float10)0.5 -
           ((((((fVar3 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13) * fVar3
               + (float10)1.605900659885421e-10) * fVar3 + (float10)-2.5052108218074604e-08) * fVar3
             + (float10)2.755731922359749e-06) * fVar3 + (float10)-0.00019841269841269427) * fVar3 +
           (float10)0.008333333333333333) * local_34 * fVar3) * fVar3 - local_28));
  fVar6 = fVar6 + (((float10)1 - fVar6) - fVar4) +
                  ((_DAT_00437b08 +
                   (((((fVar3 * (float10)4.738303947643647e-14 + (float10)-1.1470297442401303e-11) *
                       fVar3 + (float10)2.087675440040728e-09) * fVar3 +
                     (float10)-2.755731921550712e-07) * fVar3 + (float10)2.4801587301571716e-05) *
                    fVar3 + (float10)-0.0013888888888888874) * fVar3) * fVar3 * fVar3 -
                  local_28 * local_34);
  fVar3 = fVar5;
  switch(uVar2 & 3) {
  case 1:
    fVar3 = fVar6;
    break;
  case 2:
    fVar3 = -fVar5;
    fVar5 = fVar6;
    break;
  case 3:
    fVar3 = -fVar6;
    fVar6 = fVar5;
  case 0:
    *in_ECX = fVar3;
    goto LAB_0040e892;
  }
  *in_ECX = fVar3;
  fVar6 = -fVar5;
LAB_0040e892:
  *(float10 *)((int)in_ECX + 0xc) = fVar6;
  return (char)(uVar2 & 3);
}

