
void FUN_14004dee0(longlong param_1,byte param_2)

{
  byte bVar1;
  uint *puVar2;
  uint uVar3;
  longlong lVar4;
  uint *puVar5;
  
  *(byte *)(param_1 + 0x60) = param_2;
  puVar5 = (uint *)(param_1 + 0x268);
  if (*(longlong *)(param_1 + 0x278) == 0) {
    puVar2 = (uint *)(param_1 + 0x26c);
  }
  else {
    puVar5 = (uint *)(*(longlong *)(param_1 + 0x278) + (0x2eb35835U % (ulonglong)*puVar5) * 0x10);
    puVar2 = puVar5;
  }
  uVar3 = *puVar2;
  puVar2 = (uint *)&DAT_14011eb38;
  if (uVar3 == 0) {
LAB_14004df89:
    lVar4 = *(longlong *)(puVar2 + 4) + -0x28 + (ulonglong)param_2 * 0x28;
    if (*(longlong *)(puVar2 + 4) == 0) {
      lVar4 = 0;
    }
    *(longlong *)(param_1 + 0x10) = lVar4;
    return;
  }
  puVar5 = puVar5 + 2;
LAB_14004df3f:
  puVar5 = *(uint **)puVar5;
  uVar3 = uVar3 - 1;
  lVar4 = 0;
  do {
    bVar1 = *(byte *)(*(longlong *)(puVar5 + 6) + lVar4);
    if (bVar1 == "BINARY"[lVar4]) {
      if ((ulonglong)bVar1 == 0) {
        puVar2 = puVar5;
        goto LAB_14004df89;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"BINARY"[lVar4]]) break;
    lVar4 = lVar4 + 1;
  } while( true );
  if (uVar3 == 0) goto LAB_14004df89;
  goto LAB_14004df3f;
}

