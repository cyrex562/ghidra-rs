
/* die */

int __cdecl die(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int unaff_EDI;
  int unaff_retaddr;
  
  _printf((char *)0x40);
  _exit(param_1);
  ___main(param_1);
  iVar1 = leaf_add(unaff_retaddr,2);
  iVar2 = fact(unaff_retaddr + 4);
  iVar3 = apply(0x25d0,unaff_retaddr);
  iVar4 = classify(unaff_retaddr);
  uVar5 = iVar4 + iVar3 + iVar2 + iVar1;
  _printf((char *)0x4f);
  if ((int)uVar5 < 0x186a1) {
    return 0;
  }
  die(uVar5 & 0xff);
  return unaff_EDI * 3;
}

