
undefined8 FUN_14004e290(uint *param_1,byte *param_2)

{
  byte bVar1;
  uint uVar2;
  uint *puVar3;
  uint *puVar4;
  byte *pbVar5;
  longlong lVar6;
  
  if (*(longlong *)(param_1 + 4) == 0) {
    puVar3 = param_1 + 1;
  }
  else {
    bVar1 = *param_2;
    if (bVar1 == 0) {
      uVar2 = 0;
    }
    else {
      uVar2 = 0;
      pbVar5 = param_2;
      do {
        pbVar5 = pbVar5 + 1;
        uVar2 = ((byte)(&DAT_1400fd2b0)[bVar1] + uVar2) * -0x61c8864f;
        bVar1 = *pbVar5;
      } while (bVar1 != 0);
    }
    param_1 = (uint *)(*(longlong *)(param_1 + 4) + ((ulonglong)uVar2 % (ulonglong)*param_1) * 0x10)
    ;
    puVar3 = param_1;
  }
  uVar2 = *puVar3;
  puVar3 = (uint *)&DAT_14011eb38;
  if (uVar2 == 0) {
LAB_14004e359:
    return *(undefined8 *)(puVar3 + 4);
  }
  puVar4 = param_1 + 2;
LAB_14004e311:
  puVar4 = *(uint **)puVar4;
  uVar2 = uVar2 - 1;
  lVar6 = 0;
  do {
    bVar1 = *(byte *)(*(longlong *)(puVar4 + 6) + lVar6);
    if (bVar1 == param_2[lVar6]) {
      if ((ulonglong)bVar1 == 0) {
        puVar3 = puVar4;
        goto LAB_14004e359;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[param_2[lVar6]]) break;
    lVar6 = lVar6 + 1;
  } while( true );
  if (uVar2 == 0) goto LAB_14004e359;
  goto LAB_14004e311;
}

