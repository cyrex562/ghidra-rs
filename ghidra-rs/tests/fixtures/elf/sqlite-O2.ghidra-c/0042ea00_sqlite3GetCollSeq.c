
long * sqlite3GetCollSeq(long *param_1,undefined1 param_2,long *param_3,long param_4)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  long *plVar5;
  undefined1 uVar6;
  undefined3 *puVar7;
  
  lVar1 = *param_1;
  if (param_3 == (long *)0x0) {
    if (param_4 == 0) {
      param_3 = *(long **)(lVar1 + 0x10);
    }
    else {
      param_3 = (long *)sqlite3FindCollSeq_part_0(lVar1,param_2,param_4,0);
    }
    if (param_3 != (long *)0x0) goto LAB_0042ea1e;
  }
  else {
LAB_0042ea1e:
    if (param_3[3] != 0) {
      return param_3;
    }
  }
  if (*(long *)(lVar1 + 0x170) == 0) {
LAB_0042eaae:
    if ((*(long *)(lVar1 + 0x178) != 0) && (lVar2 = sqlite3DbMallocZero(lVar1,0x38), lVar2 != 0)) {
      *(long *)(lVar2 + 0x28) = lVar1;
      *(undefined2 *)(lVar2 + 8) = 1;
      sqlite3VdbeMemSetStr(lVar2,param_4,0xffffffffffffffff,1,0);
      if (((~*(ushort *)(lVar2 + 8) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x02')) {
        lVar3 = *(long *)(lVar2 + 0x10);
joined_r0x0042eb38:
        if (lVar3 != 0) {
          (**(code **)(lVar1 + 0x178))
                    (*(undefined8 *)(lVar1 + 0x180),lVar1,*(undefined1 *)(lVar1 + 0x60),lVar3);
        }
      }
      else if ((*(ushort *)(lVar2 + 8) & 1) == 0) {
        lVar3 = valueToText(lVar2,2);
        goto joined_r0x0042eb38;
      }
      sqlite3ValueFree_part_0(lVar2);
    }
  }
  else {
    lVar2 = sqlite3DbStrDup(lVar1,param_4);
    if (lVar2 != 0) {
      (**(code **)(lVar1 + 0x170))(*(undefined8 *)(lVar1 + 0x180),lVar1,param_2,lVar2);
      sqlite3DbFreeNN(lVar1,lVar2);
      goto LAB_0042eaae;
    }
  }
  if (param_4 == 0) {
    plVar4 = *(long **)(lVar1 + 0x10);
  }
  else {
    plVar4 = (long *)sqlite3FindCollSeq_part_0(lVar1,param_2,param_4,0);
  }
  if (plVar4 == (long *)0x0) {
LAB_0042ec2f:
    sqlite3ErrorMsg(param_1,"no such collation sequence: %s",param_4);
    *(undefined4 *)(param_1 + 3) = 0x101;
    return (long *)0x0;
  }
  if (plVar4[3] == 0) {
    lVar2 = *plVar4;
    puVar7 = &aEnc_66;
    uVar6 = 3;
    if (lVar2 == 0) {
      plVar5 = *(long **)(lVar1 + 0x10);
      do {
        if (plVar5[3] != 0) goto LAB_0042ec80;
        puVar7 = (undefined3 *)((long)puVar7 + 1);
      } while (puVar7 != (undefined3 *)&DAT_004bba5b);
      goto LAB_0042ec2f;
    }
    while (plVar5 = (long *)sqlite3FindCollSeq_part_0(lVar1,uVar6,lVar2,0), plVar5[3] == 0) {
      puVar7 = (undefined3 *)((long)puVar7 + 1);
      if (puVar7 == (undefined3 *)&DAT_004bba5b) goto LAB_0042ec2f;
      uVar6 = *(undefined1 *)puVar7;
    }
LAB_0042ec80:
    lVar1 = plVar5[1];
    *plVar4 = *plVar5;
    plVar4[1] = lVar1;
    lVar1 = plVar5[2];
    lVar2 = plVar5[3];
    plVar4[4] = 0;
    plVar4[2] = lVar1;
    plVar4[3] = lVar2;
  }
  return plVar4;
}

