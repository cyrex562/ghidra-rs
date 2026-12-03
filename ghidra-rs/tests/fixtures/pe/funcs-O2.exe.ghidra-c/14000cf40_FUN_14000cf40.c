
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_14000cf40(float10 *param_1,float10 *param_2)

{
  uint uVar1;
  float10 fVar2;
  float10 fVar3;
  float10 fVar4;
  float10 fVar5;
  float10 local_98;
  float10 local_88;
  undefined1 local_58 [16];
  float10 local_48;
  byte bStack_2f;
  
  local_48 = *param_2;
  local_58._8_2_ = SUB102((unkuint10)local_48 >> 0x40,0);
  if ((local_58._8_2_ & 0x7fff) == 0x7fff) {
    local_48 = local_48 - local_48;
    *param_1 = local_48;
LAB_14000d18d:
    param_1[1] = local_48;
    return;
  }
  if (ABS(local_48) < _DAT_14002ae70) {
    if ((local_58._8_2_ & 0x7fff) < 0x3fbf) {
      *param_1 = local_48;
      fVar5 = (float10)1;
    }
    else {
      fVar4 = local_48 * local_48;
      *param_1 = local_48 * fVar4 *
                 (((((((fVar4 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13) *
                       fVar4 + (float10)1.605900659885421e-10) * fVar4 +
                     (float10)-2.5052108218074604e-08) * fVar4 + (float10)2.755731922359749e-06) *
                    fVar4 + (float10)-0.00019841269841269427) * fVar4 +
                  (float10)0.008333333333333333) * fVar4 + _DAT_14002af10) + local_48;
      fVar5 = (float10)1 - fVar4 * (float10)0.5;
      bStack_2f = (byte)((unkuint10)local_48 >> 0x48);
      fVar3 = (float10)0;
      if ((bStack_2f & 0x80) != 0) {
        fVar3 = -(float10)0;
      }
      local_48 = (fVar4 * (_DAT_14002af00 +
                          (((((fVar4 * (float10)4.738303947643647e-14 +
                              (float10)-1.1470297442401303e-11) * fVar4 +
                             (float10)2.087675440040728e-09) * fVar4 +
                            (float10)-2.755731921550712e-07) * fVar4 +
                           (float10)2.4801587301571716e-05) * fVar4 +
                          (float10)-0.0013888888888888874) * fVar4) * fVar4 - fVar3) +
                 (((float10)1 - fVar5) - fVar4 * (float10)0.5);
    }
    local_48 = fVar5 + local_48;
    goto LAB_14000d18d;
  }
  local_58._0_10_ = local_48;
  uVar1 = FUN_1400083c0(&local_48,&local_98);
  fVar5 = local_98 * local_98;
  fVar2 = (float10)0.5 * fVar5;
  fVar3 = (float10)1 - fVar2;
  fVar4 = local_98 -
          (_DAT_14002aec0 * local_98 * fVar5 +
          ((local_88 * (float10)0.5 -
           ((((((fVar5 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13) * fVar5
               + (float10)1.605900659885421e-10) * fVar5 + (float10)-2.5052108218074604e-08) * fVar5
             + (float10)2.755731922359749e-06) * fVar5 + (float10)-0.00019841269841269427) * fVar5 +
           (float10)0.008333333333333333) * local_98 * fVar5) * fVar5 - local_88));
  fVar3 = (((float10)1 - fVar3) - fVar2) +
          ((_DAT_14002af00 +
           (((((fVar5 * (float10)4.738303947643647e-14 + (float10)-1.1470297442401303e-11) * fVar5 +
              (float10)2.087675440040728e-09) * fVar5 + (float10)-2.755731921550712e-07) * fVar5 +
            (float10)2.4801587301571716e-05) * fVar5 + (float10)-0.0013888888888888874) * fVar5) *
           fVar5 * fVar5 - local_98 * local_88) + fVar3;
  fVar5 = fVar4;
  switch(uVar1 & 3) {
  case 1:
    fVar5 = fVar3;
    break;
  case 2:
    fVar5 = -fVar4;
    fVar4 = fVar3;
    break;
  case 3:
    fVar5 = -fVar3;
    fVar3 = fVar4;
  case 0:
    *param_1 = fVar5;
    goto LAB_14000d1a8;
  }
  *param_1 = fVar5;
  fVar3 = -fVar4;
LAB_14000d1a8:
  param_1[1] = fVar3;
  return;
}

