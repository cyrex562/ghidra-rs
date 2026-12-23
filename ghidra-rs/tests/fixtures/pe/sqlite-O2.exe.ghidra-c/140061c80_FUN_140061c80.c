
longlong FUN_140061c80(longlong *param_1,longlong param_2,int *param_3)

{
  if (param_2 == 0) {
    FUN_1400508e0(*param_1,param_3);
  }
  else {
    *(int **)(param_2 + 0x68) = param_3;
    FUN_140061cc0(param_1,param_2);
  }
  return param_2;
}

