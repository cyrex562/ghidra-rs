
undefined8 FUN_140001220(uint param_1,undefined4 *param_2,undefined4 *param_3,int param_4)

{
  undefined8 uVar1;
  
  if (param_1 < 10) {
    uVar1 = (&DAT_14011e7f0)[param_1];
    if (param_4 != 0) {
      (&DAT_14011e7f0)[param_1] = (&DAT_14011e7a0)[param_1];
    }
    *param_2 = (int)(&DAT_14011e7a0)[param_1];
    *param_3 = (int)uVar1;
    uVar1 = 0;
  }
  else {
    uVar1 = 0x15;
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x57a6)
    ;
  }
  return uVar1;
}

