
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float10 * FUN_140008cf0(float10 *param_1,float10 *param_2)

{
  bool bVar1;
  uint uVar2;
  float10 fVar3;
  float10 fVar4;
  float10 fVar5;
  float10 fVar6;
  float10 local_a8;
  float10 local_98;
  float10 local_78;
  undefined1 local_68 [16];
  float10 local_58;
  float10 local_48;
  float10 local_38 [2];
  
  local_58 = *param_2;
  local_68._8_2_ = SUB102((unkuint10)local_58 >> 0x40,0);
  if ((local_68._8_2_ & 0x7fff) == 0x7fff) {
    local_58 = local_58 - local_58;
  }
  else {
    fVar3 = ABS(local_58);
    if (_DAT_14002a570 <= fVar3) {
      local_68._0_10_ = local_58;
      uVar2 = FUN_140009190(&local_58,&local_a8);
      local_38[0] = local_98;
      local_48 = local_a8;
      FUN_14000aaa0(&local_78,&local_48,local_38,uVar2 & 1);
      *param_1 = local_78;
      return param_1;
    }
    if (0x3fde < (local_68._8_2_ & 0x7fff)) {
      if (fVar3 < _DAT_14002a580) {
        bVar1 = false;
        fVar4 = local_58;
      }
      else {
        fVar4 = -local_58;
        bVar1 = local_58 < fVar4;
        if (local_58 < fVar4) {
          local_58 = fVar4;
        }
        fVar4 = _DAT_14002a590 + (_DAT_14002a570 - local_58);
      }
      fVar5 = fVar4 * fVar4;
      fVar6 = fVar5 * fVar5;
      fVar5 = _DAT_14002a630 * fVar4 * fVar5 +
              fVar5 * (((_DAT_14002a620 +
                        fVar6 * (((((fVar6 * (float10)-3.260907673505018e-06 +
                                    (float10)2.4196006108814377e-06) * fVar6 +
                                   (float10)3.844016574730316e-05) * fVar6 +
                                  (float10)0.00023907843576635544) * fVar6 +
                                 (float10)0.0014558334756312418) * fVar6 +
                                (float10)0.008863235525661959)) * fVar5 +
                       ((((((fVar6 * (float10)2.326131314255941e-06 + (float10)7.829345693813284e-06
                            ) * fVar6 + (float10)1.8082171885432524e-05) * fVar6 +
                          (float10)9.71546256565389e-05) * fVar6 + (float10)0.0005900353870086226) *
                         fVar6 + (float10)0.003592128111378653) * fVar6 +
                       (float10)0.021869488536312216) * fVar6 + _DAT_14002a5e0) * fVar4 * fVar5 +
                      (float10)0) + (float10)0;
      local_58 = fVar4 + fVar5;
      if (_DAT_14002a580 <= fVar3) {
        fVar4 = (fVar5 - (local_58 * local_58) / (local_58 + (float10)1)) + fVar4;
        local_58 = (float10)1 - (fVar4 + fVar4);
        if (bVar1) {
          local_58 = -local_58;
        }
      }
    }
  }
  *param_1 = local_58;
  return param_1;
}

