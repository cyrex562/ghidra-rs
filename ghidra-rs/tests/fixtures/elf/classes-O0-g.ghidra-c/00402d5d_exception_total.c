
int exception_total(int argc)

{
  int iVar1;
  int argc_local;
  int r;
  int i;
  Failure *f;
  
  r = 0;
  for (i = argc; i <= argc + 5; i = i + 1) {
    iVar1 = outer(i);
    r = r + iVar1;
  }
                    /* try { // try from 00402da5 to 00402da9 has its CatchHandler @ 00402db2 */
  iVar1 = guarded(argc * 200 + 0x68);
  return r + iVar1;
}

