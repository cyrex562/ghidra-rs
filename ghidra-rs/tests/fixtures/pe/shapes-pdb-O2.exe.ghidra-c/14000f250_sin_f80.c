
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float10 * __cdecl sin_f80(float10 *__return_storage_ptr__,float10 *param_1)

{
  uint uVar1;
  float10 fVar2;
  float10 fVar3;
  float10 local_78;
  float10 local_68;
  undefined1 local_48 [16];
  float10 local_38 [2];
  
  local_38[0] = *param_1;
  local_48._8_2_ = SUB102((unkuint10)local_38[0] >> 0x40,0);
  if ((local_48._8_2_ & 0x7fff) == 0x7fff) {
    local_38[0] = local_38[0] - local_38[0];
  }
  else if (_DAT_14002b410 <= ABS(local_38[0])) {
    local_48._0_10_ = local_38[0];
    uVar1 = rem_pio2l__func_34(local_38,(float10 (*) [2])&local_78);
    fVar2 = local_78 * local_78;
    switch(uVar1 & 3) {
    case 0:
      local_38[0] = local_78 -
                    (_DAT_14002b4a0 * local_78 * fVar2 +
                    ((local_68 * (float10)0.5 -
                     ((((((fVar2 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13
                          ) * fVar2 + (float10)1.605900659885421e-10) * fVar2 +
                        (float10)-2.5052108218074604e-08) * fVar2 + (float10)2.755731922359749e-06)
                       * fVar2 + (float10)-0.00019841269841269427) * fVar2 +
                     (float10)0.008333333333333333) * local_78 * fVar2) * fVar2 - local_68));
      break;
    case 1:
      local_38[0] = (float10)1 - fVar2 * (float10)0.5;
      local_38[0] = (((float10)1 - local_38[0]) - fVar2 * (float10)0.5) +
                    (fVar2 * (_DAT_14002b450 +
                             (((((fVar2 * (float10)4.738303947643647e-14 +
                                 (float10)-1.1470297442401303e-11) * fVar2 +
                                (float10)2.087675440040728e-09) * fVar2 +
                               (float10)-2.755731921550712e-07) * fVar2 +
                              (float10)2.4801587301571716e-05) * fVar2 +
                             (float10)-0.0013888888888888874) * fVar2) * fVar2 - local_78 * local_68
                    ) + local_38[0];
      break;
    case 2:
      local_38[0] = -(local_78 -
                     (_DAT_14002b4a0 * local_78 * fVar2 +
                     (fVar2 * (local_68 * (float10)0.5 -
                              ((((((fVar2 * (float10)2.6174587166648325e-15 +
                                   (float10)-7.642977998302456e-13) * fVar2 +
                                  (float10)1.605900659885421e-10) * fVar2 +
                                 (float10)-2.5052108218074604e-08) * fVar2 +
                                (float10)2.755731922359749e-06) * fVar2 +
                               (float10)-0.00019841269841269427) * fVar2 +
                              (float10)0.008333333333333333) * local_78 * fVar2) - local_68)));
      break;
    case 3:
      fVar3 = (float10)1 - fVar2 * (float10)0.5;
      local_38[0] = -((((float10)1 - fVar3) - fVar2 * (float10)0.5) +
                      (fVar2 * (_DAT_14002b450 +
                               (((((fVar2 * (float10)4.738303947643647e-14 +
                                   (float10)-1.1470297442401303e-11) * fVar2 +
                                  (float10)2.087675440040728e-09) * fVar2 +
                                 (float10)-2.755731921550712e-07) * fVar2 +
                                (float10)2.4801587301571716e-05) * fVar2 +
                               (float10)-0.0013888888888888874) * fVar2) * fVar2 -
                      local_78 * local_68) + fVar3);
    }
  }
  else if (0x3fde < (local_48._8_2_ & 0x7fff)) {
    fVar2 = local_38[0] * local_38[0];
    local_38[0] = local_38[0] * fVar2 *
                  (_DAT_14002b4b0 +
                  ((((((fVar2 * (float10)2.6174587166648325e-15 + (float10)-7.642977998302456e-13) *
                       fVar2 + (float10)1.605900659885421e-10) * fVar2 +
                     (float10)-2.5052108218074604e-08) * fVar2 + (float10)2.755731922359749e-06) *
                    fVar2 + (float10)-0.00019841269841269427) * fVar2 +
                  (float10)0.008333333333333333) * fVar2) + local_38[0];
  }
  *__return_storage_ptr__ = local_38[0];
  return __return_storage_ptr__;
}

