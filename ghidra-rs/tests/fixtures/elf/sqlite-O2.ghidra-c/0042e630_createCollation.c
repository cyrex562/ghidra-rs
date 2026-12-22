
undefined8
createCollation(long param_1,long param_2,byte param_3,undefined8 param_4,undefined8 param_5,
               undefined8 param_6)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  byte *pbVar4;
  byte bVar5;
  
  if (param_3 == 4) {
LAB_0042e7b0:
    bVar5 = 2;
    if (param_2 != 0) goto LAB_0042e66c;
LAB_0042e7bf:
    lVar2 = *(long *)(param_1 + 0x10);
    if (lVar2 == 0) {
      return 7;
    }
    if (*(long *)(lVar2 + 0x18) == 0) goto LAB_0042e72c;
LAB_0042e6a7:
    if (*(int *)(param_1 + 0xd0) != 0) {
      sqlite3ErrorWithMsg(param_1,5,
                          "unable to delete/modify collation sequence due to active statements");
      return 5;
    }
    for (lVar3 = *(long *)(param_1 + 8); lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x10)) {
      *(byte *)(lVar3 + 0xce) = *(byte *)(lVar3 + 0xce) & 0xfc | 1;
    }
    bVar1 = *(byte *)(lVar2 + 8);
    if ((bVar1 & 0xf7) == bVar5) {
      lVar3 = findElementWithHash(param_1 + 0x260,param_2,0);
      lVar3 = *(long *)(lVar3 + 0x10);
      pbVar4 = (byte *)(lVar3 + 8);
      if (*pbVar4 == bVar1) goto LAB_0042e86a;
      while (pbVar4 = pbVar4 + 0x28, pbVar4 != (byte *)(lVar3 + 0x80)) {
        if (*pbVar4 == *(byte *)(lVar2 + 8)) {
LAB_0042e86a:
          if (*(code **)(pbVar4 + 0x18) != (code *)0x0) {
            (**(code **)(pbVar4 + 0x18))(*(undefined8 *)(pbVar4 + 8));
          }
          pbVar4[0x10] = 0;
          pbVar4[0x11] = 0;
          pbVar4[0x12] = 0;
          pbVar4[0x13] = 0;
          pbVar4[0x14] = 0;
          pbVar4[0x15] = 0;
          pbVar4[0x16] = 0;
          pbVar4[0x17] = 0;
        }
      }
    }
    if (param_2 != 0) goto LAB_0042e6fb;
    lVar2 = *(long *)(param_1 + 0x10);
  }
  else {
    if (4 < param_3) {
      if (param_3 != 8) goto LAB_0042e775;
      goto LAB_0042e7b0;
    }
    if (2 < (byte)(param_3 - 1)) {
LAB_0042e775:
      sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x2952c,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      return 0x15;
    }
    bVar5 = param_3;
    if (param_2 == 0) goto LAB_0042e7bf;
LAB_0042e66c:
    lVar2 = sqlite3FindCollSeq_part_0(param_1,bVar5,param_2,0);
    if ((lVar2 != 0) && (*(long *)(lVar2 + 0x18) != 0)) goto LAB_0042e6a7;
LAB_0042e6fb:
    lVar2 = sqlite3FindCollSeq_part_0(param_1,bVar5,param_2,1);
  }
  if (lVar2 == 0) {
    return 7;
  }
LAB_0042e72c:
  *(undefined8 *)(lVar2 + 0x18) = param_5;
  *(undefined8 *)(lVar2 + 0x10) = param_4;
  *(undefined8 *)(lVar2 + 0x20) = param_6;
  *(byte *)(lVar2 + 8) = param_3 & 8 | bVar5;
  *(undefined4 *)(param_1 + 0x50) = 0;
  if (*(long *)(param_1 + 0x188) != 0) {
    sqlite3ErrorFinish(param_1,0);
  }
  return 0;
}

