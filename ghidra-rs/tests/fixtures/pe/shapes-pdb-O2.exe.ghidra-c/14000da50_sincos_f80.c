
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 __cdecl sincos_f80(struct___f80__f80__ *param_1,float10 *param_2)

{
  uint uVar1;
  undefined1 uVar2;
  ushort uVar3;
  uint uVar4;
  float10 fVar5;
  float10 fVar6;
  float10 fVar7;
  float10 fVar8;
  float10 local_98;
  float10 local_88;
  undefined1 local_58 [16];
  float10 local_48;
  byte bStack_2f;
  undefined1 local_20 [16];
  
  local_48 = *param_2;
  local_58._8_2_ = SUB102((unkuint10)local_48 >> 0x40,0);
  uVar3 = local_58._8_2_ & 0x7fff;
  uVar2 = (undefined1)uVar3;
  if (uVar3 == 0x7fff) {
    local_48 = local_48 - local_48;
    param_1->_ = local_48;
LAB_14000dc9d:
    param_1->_ = local_48;
    return uVar2;
  }
  if (ABS(local_48) < _DAT_14002afa0) {
    if (uVar3 < 0x3fbf) {
      if (uVar3 == 0) {
        uVar2 = SUB81(local_20,0);
      }
      param_1->_ = local_48;
      fVar8 = (float10)1;
    }
    else {
      fVar7 = local_48 * local_48;
      param_1->_ = local_48 * fVar7 *
                   (((((((fVar7 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13)
                         * fVar7 + (float10)1.605900659885421e-10) * fVar7 +
                       (float10)-2.5052108218074604e-08) * fVar7 + (float10)2.755731922359749e-06) *
                      fVar7 + (float10)-0.00019841269841269427) * fVar7 +
                    (float10)0.008333333333333333) * fVar7 + _DAT_14002b040) + local_48;
      fVar8 = (float10)1 - fVar7 * (float10)0.5;
      bStack_2f = (byte)((unkuint10)local_48 >> 0x48);
      fVar6 = (float10)0;
      if ((bStack_2f & 0x80) != 0) {
        fVar6 = -(float10)0;
      }
      local_48 = (fVar7 * (_DAT_14002b030 +
                          (((((fVar7 * (float10)4.738303947643647e-14 +
                              (float10)-1.1470297442401303e-11) * fVar7 +
                             (float10)2.087675440040728e-09) * fVar7 +
                            (float10)-2.755731921550712e-07) * fVar7 +
                           (float10)2.4801587301571716e-05) * fVar7 +
                          (float10)-0.0013888888888888874) * fVar7) * fVar7 - fVar6) +
                 (((float10)1 - fVar8) - fVar7 * (float10)0.5);
    }
    local_48 = fVar8 + local_48;
    goto LAB_14000dc9d;
  }
  local_58._0_10_ = local_48;
  uVar4 = rem_pio2l__func_34(&local_48,(float10 (*) [2])&local_98);
  fVar8 = local_98 * local_98;
  fVar5 = (float10)0.5 * fVar8;
  fVar6 = (float10)1 - fVar5;
  fVar7 = local_98 -
          (_DAT_14002aff0 * local_98 * fVar8 +
          ((local_88 * (float10)0.5 -
           ((((((fVar8 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13) * fVar8
               + (float10)1.605900659885421e-10) * fVar8 + (float10)-2.5052108218074604e-08) * fVar8
             + (float10)2.755731922359749e-06) * fVar8 + (float10)-0.00019841269841269427) * fVar8 +
           (float10)0.008333333333333333) * local_98 * fVar8) * fVar8 - local_88));
  fVar6 = (((float10)1 - fVar6) - fVar5) +
          ((_DAT_14002b030 +
           (((((fVar8 * (float10)4.738303947643647e-14 + (float10)-1.1470297442401303e-11) * fVar8 +
              (float10)2.087675440040728e-09) * fVar8 + (float10)-2.755731921550712e-07) * fVar8 +
            (float10)2.4801587301571716e-05) * fVar8 + (float10)-0.0013888888888888874) * fVar8) *
           fVar8 * fVar8 - local_98 * local_88) + fVar6;
  uVar1 = (&switchD_14000dbc7::switchdataD_140033388)[uVar4 & 3];
  fVar8 = fVar7;
  switch(uVar4 & 3) {
  case 1:
    fVar8 = fVar6;
    break;
  case 2:
    fVar8 = -fVar7;
    fVar7 = fVar6;
    break;
  case 3:
    fVar8 = -fVar6;
    fVar6 = fVar7;
  case 0:
    param_1->_ = fVar8;
    goto LAB_14000dcb8;
  }
  param_1->_ = fVar8;
  fVar6 = -fVar7;
LAB_14000dcb8:
  param_1->_ = fVar6;
  return (char)uVar1 + -0x78;
}

