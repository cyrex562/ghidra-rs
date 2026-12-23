
undefined8 FUN_1400022dc(int *param_1)

{
  undefined8 uVar1;
  undefined8 in_x7;
  char *pcVar2;
  
  if (*param_1 - 1U < 6) {
    pcVar2 = &DAT_1400252a4 + *(int *)(&DAT_1400252a4 + (ulonglong)(*param_1 - 1U) * 4);
  }
  else {
    pcVar2 = "Unknown error";
  }
  uVar1 = __acrt_iob_func(2);
  FUN_140024874(uVar1,"_matherr(): %s in %s(%g, %g)  (retval=%g)\n",pcVar2,
                *(undefined8 *)(param_1 + 2),*(undefined8 *)(param_1 + 4),
                *(undefined8 *)(param_1 + 6),*(undefined8 *)(param_1 + 8),in_x7);
  return 0;
}

