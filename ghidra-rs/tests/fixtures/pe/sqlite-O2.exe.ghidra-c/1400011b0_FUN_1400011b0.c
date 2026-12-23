
undefined8 FUN_1400011b0(uint param_1,undefined8 *param_2,undefined8 *param_3,int param_4)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  if (param_1 < 10) {
    uVar1 = (&DAT_14011e7a0)[param_1];
    *param_2 = uVar1;
    *param_3 = (&DAT_14011e7f0)[param_1];
    uVar2 = 0;
    if (param_4 != 0) {
      (&DAT_14011e7f0)[param_1] = uVar1;
    }
  }
  else {
    uVar2 = 0x15;
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x57a6)
    ;
  }
  return uVar2;
}

