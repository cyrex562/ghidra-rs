
int FUN_140001040(int param_1)

{
  undefined4 local_18 [6];
  
  if (param_1 % 5 == 4) {
    FUN_1400034c0(local_18,param_1,"risky");
                    /* WARNING: Subroutine does not return */
    _CxxThrowException(local_18,(ThrowInfo *)&DAT_140008628);
  }
  return param_1 << 1;
}

