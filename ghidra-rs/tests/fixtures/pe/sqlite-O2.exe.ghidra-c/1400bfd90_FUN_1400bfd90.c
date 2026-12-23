
void FUN_1400bfd90(longlong *param_1,byte *param_2)

{
  longlong *plVar1;
  byte bVar2;
  longlong lVar3;
  byte bVar4;
  
  bVar2 = *param_2;
  bVar4 = bVar2 - 0x30;
  if (2 < bVar4) {
    lVar3 = 0;
    bVar4 = bVar2;
    do {
      if (bVar4 == (&DAT_1401011ac)[lVar3]) {
        if (bVar4 == 0) goto code_r0x0001400bfdf8;
      }
      else if ((&DAT_1400fd2b0)[bVar4] != (&DAT_1400fd2b0)[(byte)(&DAT_1401011ac)[lVar3]]) {
        lVar3 = 0;
        goto LAB_1400bfe28;
      }
      bVar4 = param_2[lVar3 + 1];
      lVar3 = lVar3 + 1;
    } while( true );
  }
LAB_1400bfe3f:
  lVar3 = *param_1;
  if (bVar4 != *(byte *)(lVar3 + 0x62)) {
    plVar1 = *(longlong **)(*(longlong *)(lVar3 + 0x20) + 0x28);
    if (plVar1 != (longlong *)0x0) {
      if ((*(char *)(lVar3 + 0x61) == '\0') || ((char)plVar1[2] != '\0')) {
        FUN_1400117e0(param_1);
        return;
      }
      FUN_140032110(plVar1);
      *(undefined8 *)(*(longlong *)(lVar3 + 0x20) + 0x28) = 0;
      FUN_14000b960(lVar3);
    }
    *(byte *)(lVar3 + 0x62) = bVar4;
  }
  return;
code_r0x0001400bfdf8:
  bVar4 = 1;
  goto LAB_1400bfe3f;
LAB_1400bfe28:
  if (bVar2 == "memory"[lVar3]) {
    if (bVar2 == 0) goto code_r0x0001400bfe36;
  }
  else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)"memory"[lVar3]]) {
    bVar4 = 0;
    goto LAB_1400bfe3f;
  }
  bVar2 = param_2[lVar3 + 1];
  lVar3 = lVar3 + 1;
  goto LAB_1400bfe28;
code_r0x0001400bfe36:
  bVar4 = 2;
  goto LAB_1400bfe3f;
}

