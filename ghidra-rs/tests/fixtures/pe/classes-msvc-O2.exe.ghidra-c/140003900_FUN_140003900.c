
undefined8 FUN_140003900(undefined8 param_1,longlong param_2)

{
  if (100 < **(int **)(param_2 + 0x20)) {
                    /* WARNING: Subroutine does not return */
    _CxxThrowException((void *)0x0,(ThrowInfo *)0x0);
  }
  *(int *)(param_2 + 0x50) = -**(int **)(param_2 + 0x20);
  return 0;
}

