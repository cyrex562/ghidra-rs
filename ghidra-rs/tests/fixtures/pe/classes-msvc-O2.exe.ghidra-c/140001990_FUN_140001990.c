
int FUN_140001990(int param_1)

{
  undefined4 local_20 [8];
  
  if (param_1 % 5 == 4) {
    FUN_140001320(local_20,param_1,"risky");
                    /* WARNING: Subroutine does not return */
    _CxxThrowException(local_20,(ThrowInfo *)&DAT_1400053d8);
  }
  return param_1 * 2;
}

