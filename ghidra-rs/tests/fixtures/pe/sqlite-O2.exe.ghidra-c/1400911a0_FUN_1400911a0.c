
ulonglong FUN_1400911a0(longlong param_1,ulonglong param_2)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  
  if ((*(byte *)(*(longlong *)(param_2 + 0x28) + 7) & 1) != 0) {
    return 0;
  }
  uVar5 = param_1 + 8;
joined_r0x0001400911c1:
  if (param_2 <= uVar5) {
    return 0;
  }
  lVar3 = *(longlong *)(uVar5 + 0x28);
  if ((((lVar3 != 0) && ((*(byte *)(uVar5 + 0x40) & 0x10) == 0)) &&
      (*(longlong *)(uVar5 + 0x10) != 0)) &&
     ((lVar4 = *(longlong *)(*(longlong *)(uVar5 + 0x20) + 0x60),
      lVar4 == *(longlong *)(*(longlong *)(param_2 + 0x20) + 0x60) &&
      (*(longlong *)(param_2 + 0x10) != 0)))) {
    lVar6 = 0;
    do {
      bVar1 = *(byte *)(*(longlong *)(uVar5 + 0x10) + lVar6);
      bVar2 = *(byte *)(*(longlong *)(param_2 + 0x10) + lVar6);
      if (bVar1 == bVar2) {
        if ((ulonglong)bVar1 == 0) goto code_r0x000140091243;
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) break;
      lVar6 = lVar6 + 1;
    } while( true );
  }
  goto LAB_1400911e0;
code_r0x000140091243:
  if (((lVar4 != 0) || (*(int *)(*(longlong *)(param_2 + 0x28) + 0x10) == *(int *)(lVar3 + 0x10)))
     && ((*(byte *)(lVar3 + 7) & 1) == 0)) {
    return uVar5;
  }
LAB_1400911e0:
  uVar5 = uVar5 + 0x70;
  goto joined_r0x0001400911c1;
}

