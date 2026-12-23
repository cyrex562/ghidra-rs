
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float10 * __cdecl cos_f80(float10 *__return_storage_ptr__,float10 *param_1)

{
  uint uVar1;
  float10 fVar2;
  float10 fVar3;
  float10 fVar4;
  float10 local_68;
  float10 local_58;
  undefined1 local_48 [16];
  float10 local_38;
  byte bStack_1f;
  
  local_38 = *param_1;
  local_48._8_2_ = SUB102((unkuint10)local_38 >> 0x40,0);
  if ((local_48._8_2_ & 0x7fff) == 0x7fff) {
    local_38 = local_38 - local_38;
    goto LAB_140024741;
  }
  if (ABS(local_38) < _DAT_1400593c0) {
    if ((local_48._8_2_ & 0x7fff) < 0x3fbf) {
      local_38 = (float10)1 + local_38;
    }
    else {
      fVar3 = local_38 * local_38;
      fVar4 = (float10)1 - fVar3 * (float10)0.5;
      bStack_1f = (byte)((unkuint10)local_38 >> 0x48);
      fVar2 = (float10)0;
      if ((bStack_1f & 0x80) != 0) {
        fVar2 = -(float10)0;
      }
      local_38 = (((float10)1 - fVar4) - fVar3 * (float10)0.5) +
                 (fVar3 * (_DAT_140059450 +
                          (((((fVar3 * (float10)4.738303947643647e-14 +
                              (float10)-1.1470297442401303e-11) * fVar3 +
                             (float10)2.087675440040728e-09) * fVar3 +
                            (float10)-2.755731921550712e-07) * fVar3 +
                           (float10)2.4801587301571716e-05) * fVar3 +
                          (float10)-0.0013888888888888874) * fVar3) * fVar3 - fVar2) + fVar4;
    }
    goto LAB_140024741;
  }
  local_48._0_10_ = local_38;
  uVar1 = rem_pio2l__func_34(&local_38,(float10 (*) [2])&local_68);
  fVar2 = local_68 * local_68;
  switch(uVar1 & 3) {
  case 0:
    local_38 = (float10)1 - fVar2 * (float10)0.5;
    local_38 = (((float10)1 - local_38) - fVar2 * (float10)0.5) +
               (fVar2 * (_DAT_140059450 +
                        (((((fVar2 * (float10)4.738303947643647e-14 +
                            (float10)-1.1470297442401303e-11) * fVar2 +
                           (float10)2.087675440040728e-09) * fVar2 + (float10)-2.755731921550712e-07
                          ) * fVar2 + (float10)2.4801587301571716e-05) * fVar2 +
                        (float10)-0.0013888888888888874) * fVar2) * fVar2 - local_68 * local_58) +
               local_38;
    goto LAB_140024741;
  case 1:
    local_38 = local_68 -
               (_DAT_140059410 * local_68 * fVar2 +
               (fVar2 * (local_58 * (float10)0.5 -
                        ((((((fVar2 * (float10)2.6174587166648325e-15 +
                             (float10)-7.642977998302456e-13) * fVar2 +
                            (float10)1.605900659885421e-10) * fVar2 +
                           (float10)-2.5052108218074604e-08) * fVar2 +
                          (float10)2.755731922359749e-06) * fVar2 + (float10)-0.00019841269841269427
                         ) * fVar2 + (float10)0.008333333333333333) * local_68 * fVar2) - local_58))
    ;
    break;
  case 2:
    local_38 = (float10)1 - fVar2 * (float10)0.5;
    local_38 = (((float10)1 - local_38) - fVar2 * (float10)0.5) +
               (fVar2 * (_DAT_140059450 +
                        (((((fVar2 * (float10)4.738303947643647e-14 +
                            (float10)-1.1470297442401303e-11) * fVar2 +
                           (float10)2.087675440040728e-09) * fVar2 + (float10)-2.755731921550712e-07
                          ) * fVar2 + (float10)2.4801587301571716e-05) * fVar2 +
                        (float10)-0.0013888888888888874) * fVar2) * fVar2 - local_68 * local_58) +
               local_38;
    break;
  case 3:
    local_38 = local_68 -
               (_DAT_140059410 * local_68 * fVar2 +
               ((local_58 * (float10)0.5 -
                ((((((fVar2 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13) *
                     fVar2 + (float10)1.605900659885421e-10) * fVar2 +
                   (float10)-2.5052108218074604e-08) * fVar2 + (float10)2.755731922359749e-06) *
                  fVar2 + (float10)-0.00019841269841269427) * fVar2 + (float10)0.008333333333333333)
                * local_68 * fVar2) * fVar2 - local_58));
    goto LAB_140024741;
  }
  local_38 = -local_38;
LAB_140024741:
  *__return_storage_ptr__ = local_38;
  return __return_storage_ptr__;
}

