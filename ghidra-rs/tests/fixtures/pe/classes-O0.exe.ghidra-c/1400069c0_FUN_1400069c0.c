
ulonglong FUN_1400069c0(longlong param_1,longlong *param_2)

{
  char *pcVar1;
  char *pcVar2;
  int iVar3;
  ulonglong uVar4;
  undefined7 uVar6;
  ulonglong uVar5;
  
  if (param_2 != (longlong *)0x0) {
    uVar5 = 0;
    uVar4 = FUN_140005f70(param_2,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058d48,0);
    if (uVar4 == 0) goto LAB_140006a03;
    if ((*(uint *)(uVar4 + 0x10) & ~*(uint *)(param_1 + 0x10)) == 0) {
      pcVar1 = *(char **)(*(longlong *)(param_1 + 0x18) + 8);
      pcVar2 = *(char **)(*(longlong *)(uVar4 + 0x18) + 8);
      if (pcVar1 != pcVar2) {
        iVar3 = strcmp(pcVar1,pcVar2);
        uVar5 = uVar4;
        if (iVar3 != 0) goto LAB_140006a01;
      }
      pcVar1 = *(char **)(*(longlong *)(param_1 + 0x20) + 8);
      pcVar2 = *(char **)(*(longlong *)(uVar4 + 0x20) + 8);
      uVar6 = (undefined7)(uVar5 >> 8);
      if (pcVar1 == pcVar2) {
        uVar5 = CONCAT71(uVar6,1);
      }
      else {
        iVar3 = strcmp(pcVar1,pcVar2);
        uVar5 = CONCAT71(uVar6,iVar3 == 0);
      }
      goto LAB_140006a03;
    }
  }
LAB_140006a01:
  uVar5 = 0;
LAB_140006a03:
  return uVar5 & 0xffffffff;
}

