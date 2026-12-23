
undefined8 FUN_14007cc00(longlong *param_1,longlong param_2,longlong param_3,int param_4)

{
  char cVar1;
  undefined8 uVar2;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  undefined7 extraout_var_01;
  
  uVar2 = 1;
  if (((((param_2 != 0) && (param_3 != 0)) &&
       (*(char *)(param_2 + 0x20) == *(char *)(param_3 + 0x20))) &&
      ((*(char *)(param_2 + 0x21) == *(char *)(param_3 + 0x21) &&
       (*(char *)(param_2 + 0x22) == *(char *)(param_3 + 0x22))))) &&
     (*(char *)(param_2 + 0x24) == *(char *)(param_3 + 0x24))) {
    cVar1 = FUN_14007c680(param_1,*(byte **)(param_2 + 0x28),*(byte **)(param_3 + 0x28),0xffffffff);
    if ((int)CONCAT71(extraout_var,cVar1) == 0) {
      cVar1 = FUN_14007c680(param_1,*(byte **)(param_2 + 0x30),*(byte **)(param_3 + 0x30),0xffffffff
                           );
      uVar2 = 1;
      if ((((int)CONCAT71(extraout_var_00,cVar1) == 0) &&
          (uVar2 = FUN_14007cd10(*(int **)(param_2 + 0x10),*(int **)(param_3 + 0x10),0xffffffff),
          (int)uVar2 == 0)) &&
         (uVar2 = FUN_14007cd10(*(int **)(param_2 + 0x18),*(int **)(param_3 + 0x18),0xffffffff),
         (int)uVar2 == 0)) {
        if (param_4 != 0) {
          cVar1 = FUN_14007c680(param_1,*(byte **)(param_2 + 0x48),*(byte **)(param_3 + 0x48),
                                0xffffffff);
          if ((int)CONCAT71(extraout_var_01,cVar1) != 0) {
            return CONCAT71(extraout_var_01,cVar1);
          }
        }
        uVar2 = 0;
      }
    }
    else {
      uVar2 = 1;
    }
  }
  return uVar2;
}

