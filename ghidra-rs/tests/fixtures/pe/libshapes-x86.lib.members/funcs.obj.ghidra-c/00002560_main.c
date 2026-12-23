
/* main */

int __cdecl main(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int unaff_EDI;
  
  ___main();
  iVar1 = leaf_add(param_1,2);
  iVar2 = fact(param_1 + 4);
  iVar3 = apply(0x25d0,param_1);
  iVar4 = classify(param_1);
  uVar5 = iVar4 + iVar3 + iVar2 + iVar1;
  _printf((char *)0x4f);
  if ((int)uVar5 < 0x186a1) {
    return 0;
  }
  die(uVar5 & 0xff);
  return unaff_EDI * 3;
}

