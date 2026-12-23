
uint FUN_1400193b0(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  uint uVar2;
  
  uVar2 = 7;
  if (param_1 != 0) {
    cVar1 = *(char *)(param_1 + 0x6d);
    if (((cVar1 == 'm') || (cVar1 == 'v')) || (cVar1 == -0x46)) {
      if (*(char *)(param_1 + 99) == '\0') {
        uVar2 = *(uint *)(param_1 + 0x54) & *(uint *)(param_1 + 0x50);
      }
    }
    else {
      FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                    2.65303007563209e-314,param_4);
      FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,
                    0x294f3);
      uVar2 = 0x15;
    }
  }
  return uVar2;
}

