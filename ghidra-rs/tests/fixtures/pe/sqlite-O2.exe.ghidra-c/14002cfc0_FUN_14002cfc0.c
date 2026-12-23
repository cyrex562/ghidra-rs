
uint FUN_14002cfc0(byte *param_1,int param_2,byte *param_3)

{
  uint uVar1;
  
  do {
    if ((param_1 != param_3) && ((param_2 == 0 || (*(int *)(param_1 + 0x50) == param_2)))) {
      if ((*param_1 & 0xfd) == 0) {
        if ((param_1[1] & 0x40) != 0) {
          return 0xb13;
        }
        if (*param_1 == 2) {
          *param_1 = 0;
        }
        else {
          param_1[4] = 0;
          param_1[5] = 0;
          param_1[6] = 0;
          param_1[7] = 0;
        }
        uVar1 = FUN_14002d140((longlong)param_1);
        if (uVar1 != 0) {
          param_1[1] = param_1[1] & 0xf1;
          return uVar1;
        }
        FUN_14002d050((longlong)param_1);
        *param_1 = 3;
        param_1[1] = param_1[1] & 0xf1;
      }
      else {
        FUN_14002d050((longlong)param_1);
      }
    }
    param_1 = *(byte **)(param_1 + 0x28);
    if (param_1 == (byte *)0x0) {
      return 0;
    }
  } while( true );
}

