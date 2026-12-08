
int __cdecl FUN_00401030(int param_1)

{
  undefined1 local_c [8];
  
  if (param_1 % 5 == 4) {
    FUN_00402e30(local_c,param_1,"risky");
                    /* WARNING: Subroutine does not return */
    _CxxThrowException(local_c,(ThrowInfo *)&DAT_00406ec8);
  }
  return param_1 << 1;
}

