
void errlogFunc(undefined8 param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  long lVar5;
  
  puVar2 = (undefined8 *)*param_3;
  uVar1 = *(ushort *)(puVar2 + 1);
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) == 0) {
      if (((uVar1 & 0x12) == 0) || (puVar2[2] == 0)) {
        uVar3 = 0;
        lVar5 = param_3[1];
        goto joined_r0x010eaaf0;
      }
      uVar3 = memIntValue();
    }
    else {
      uVar3 = doubleToInt64(*puVar2);
    }
    lVar5 = param_3[1];
  }
  else {
    uVar3 = *puVar2;
    lVar5 = param_3[1];
  }
joined_r0x010eaaf0:
  if (lVar5 != 0) {
    if ((((*(ushort *)(lVar5 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar5 + 10) == '\x01')) {
      uVar4 = *(undefined8 *)(lVar5 + 0x10);
      goto LAB_010eab4c;
    }
    if ((*(ushort *)(lVar5 + 8) & 1) == 0) {
      uVar4 = valueToText(lVar5,1);
      goto LAB_010eab4c;
    }
  }
  uVar4 = 0;
LAB_010eab4c:
  sqlite3_log(uVar3,"%s",uVar4);
  return;
}

