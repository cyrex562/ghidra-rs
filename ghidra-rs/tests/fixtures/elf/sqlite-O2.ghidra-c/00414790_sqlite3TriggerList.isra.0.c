
long sqlite3TriggerList_isra_0(long param_1,char param_2,long *param_3)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  undefined8 *puVar6;
  long lVar7;
  
  if (param_2 != '\0') {
    return 0;
  }
  lVar7 = param_3[0xb];
  lVar2 = *(long *)(*(long *)(param_1 + 0x20) + 0x38);
  puVar6 = *(undefined8 **)(lVar2 + 0x40);
  if (puVar6 == (undefined8 *)0x0) {
    return lVar7;
  }
  lVar3 = param_3[0xc];
LAB_004147d8:
  lVar4 = puVar6[2];
  if ((*(long *)(lVar4 + 0x30) == lVar3) && (*(long *)(lVar4 + 8) != 0)) {
    lVar5 = 0;
    do {
      bVar1 = *(byte *)(*(long *)(lVar4 + 8) + lVar5);
      if (bVar1 == *(byte *)(*param_3 + lVar5)) {
        if (bVar1 == 0) goto code_r0x0041485f;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(*param_3 + lVar5)])
      break;
      lVar5 = lVar5 + 1;
    } while( true );
  }
  goto LAB_004147e5;
code_r0x0041485f:
  if (lVar2 == *(long *)(lVar4 + 0x30)) {
LAB_004147e5:
    if ((*(char *)(lVar4 + 0x10) != -0x6b) || (*(long *)(param_1 + 0x230) != 0)) {
      puVar6 = (undefined8 *)*puVar6;
      goto joined_r0x004147d6;
    }
    lVar5 = *param_3;
    *(long *)(lVar4 + 0x30) = lVar3;
    *(long *)(lVar4 + 8) = lVar5;
  }
  puVar6 = (undefined8 *)*puVar6;
  *(long *)(lVar4 + 0x40) = lVar7;
  lVar7 = lVar4;
joined_r0x004147d6:
  if (puVar6 == (undefined8 *)0x0) {
    return lVar7;
  }
  goto LAB_004147d8;
}

