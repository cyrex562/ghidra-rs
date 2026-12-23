
void FUN_14005c4e0(undefined1 *param_1)

{
  byte bVar1;
  uint uVar2;
  longlong lVar3;
  
  if ((*(uint *)(param_1 + 4) & 0x4000400) != 0) {
    return;
  }
  lVar3 = 0;
  do {
    bVar1 = *(byte *)(*(longlong *)(param_1 + 8) + lVar3);
    if (bVar1 == (&DAT_14010498c)[lVar3]) {
      if ((ulonglong)bVar1 == 0) goto code_r0x00014005c533;
    }
    else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)(&DAT_14010498c)[lVar3]]) {
      lVar3 = 0;
      break;
    }
    lVar3 = lVar3 + 1;
  } while( true );
LAB_14005c55f:
  bVar1 = *(byte *)(*(longlong *)(param_1 + 8) + lVar3);
  if (bVar1 == "false"[lVar3]) {
    if ((ulonglong)bVar1 == 0) goto code_r0x00014005c573;
  }
  else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"false"[lVar3]]) {
    return;
  }
  lVar3 = lVar3 + 1;
  goto LAB_14005c55f;
code_r0x00014005c573:
  uVar2 = 0x20000000;
  goto LAB_14005c578;
code_r0x00014005c533:
  uVar2 = 0x10000000;
LAB_14005c578:
  *param_1 = 0xa9;
  *(uint *)(param_1 + 4) = uVar2 | *(uint *)(param_1 + 4);
  return;
}

