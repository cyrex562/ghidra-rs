
undefined8 exprNodeIsDeterministic(long param_1,char *param_2)

{
  if ((*param_2 == -0x55) && (((byte)param_2[6] >> 3 & 1) == 0)) {
    *(undefined2 *)(param_1 + 0x24) = 0;
    return 2;
  }
  return 0;
}

