
char * __cdecl FUN_004013e0(char *param_1,uint param_2)

{
  uint uVar1;
  char *pcVar2;
  
  if (param_2 < 10) {
    param_1[-1] = (char)param_2 + '0';
    return param_1 + -1;
  }
  do {
    pcVar2 = param_1;
    param_1 = pcVar2 + -2;
    uVar1 = param_2 / 100;
    *(undefined2 *)param_1 = *(undefined2 *)(&DAT_00404120 + (param_2 % 100) * 2);
    param_2 = uVar1;
  } while (9 < uVar1);
  if (uVar1 != 0) {
    param_1 = pcVar2 + -3;
    *param_1 = (char)uVar1 + '0';
  }
  return param_1;
}

