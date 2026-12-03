
int main(int argc,char **argv)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint param1;
  char **argv_local;
  int argc_local;
  int sum;
  
  iVar1 = leaf_add(argc,2);
  iVar2 = fact(argc + 4);
  iVar3 = apply(triple,argc);
  iVar4 = classify(argc);
  param1 = iVar4 + iVar1 + iVar2 + iVar3;
  printf("sum=%d\n",param1);
  if (100000 < (int)param1) {
                    /* WARNING: Subroutine does not return */
    die(param1 & 0xff);
  }
  return 0;
}

