
undefined8 sqlite3WindowCompare(undefined8 param_1,long param_2,long param_3,int param_4)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = 1;
  if (((((param_2 != 0) && (param_3 != 0)) &&
       (*(char *)(param_2 + 0x20) == *(char *)(param_3 + 0x20))) &&
      ((*(char *)(param_2 + 0x21) == *(char *)(param_3 + 0x21) &&
       (*(char *)(param_2 + 0x22) == *(char *)(param_3 + 0x22))))) &&
     (*(char *)(param_2 + 0x24) == *(char *)(param_3 + 0x24))) {
    iVar1 = sqlite3ExprCompare(param_1,*(undefined8 *)(param_2 + 0x28),
                               *(undefined8 *)(param_3 + 0x28),0xffffffff);
    if ((iVar1 == 0) &&
       (iVar1 = sqlite3ExprCompare(param_1,*(undefined8 *)(param_2 + 0x30),
                                   *(undefined8 *)(param_3 + 0x30),0xffffffff), iVar1 == 0)) {
      uVar2 = sqlite3ExprListCompare
                        (*(undefined8 *)(param_2 + 0x10),*(undefined8 *)(param_3 + 0x10),0xffffffff)
      ;
      if ((((int)uVar2 == 0) &&
          (uVar2 = sqlite3ExprListCompare
                             (*(undefined8 *)(param_2 + 0x18),*(undefined8 *)(param_3 + 0x18),
                              0xffffffff), (int)uVar2 == 0)) &&
         ((param_4 == 0 ||
          (uVar2 = sqlite3ExprCompare(param_1,*(undefined8 *)(param_2 + 0x48),
                                      *(undefined8 *)(param_3 + 0x48),0xffffffff), (int)uVar2 == 0))
         )) {
        uVar2 = 0;
      }
    }
    else {
      uVar2 = 1;
    }
  }
  return uVar2;
}

