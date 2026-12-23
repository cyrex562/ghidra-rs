
undefined8 * sqlite3ExprListDup(long param_1,int *param_2,undefined4 param_3)

{
  undefined8 *puVar1;
  byte bVar2;
  byte bVar3;
  undefined1 uVar4;
  byte bVar5;
  char cVar6;
  uint uVar7;
  undefined8 *puVar8;
  long lVar9;
  usize uVar10;
  long lVar11;
  char *pcVar12;
  c_char *s;
  ____u8 dest;
  long lVar13;
  int iVar14;
  long local_70;
  long local_68;
  
  if (param_2 == (int *)0x0) {
    return (undefined8 *)0x0;
  }
  if ((param_1 != 0) && (param_2 < *(int **)(param_1 + 0x1e8))) {
    if (*(int **)(param_1 + 0x1d8) <= param_2) {
      uVar7 = 0x80;
      goto LAB_010a8fb0;
    }
    if (*(int **)(param_1 + 0x1e0) <= param_2) {
      uVar7 = (uint)*(ushort *)(param_1 + 0x19e);
      goto LAB_010a8fb0;
    }
  }
  uVar7 = (*DAT_01118580)(param_2);
LAB_010a8fb0:
  puVar8 = (undefined8 *)sqlite3DbMallocRawNN(param_1,(long)(int)uVar7);
  if ((puVar8 != (undefined8 *)0x0) &&
     (iVar14 = *param_2, *puVar8 = *(undefined8 *)param_2, 0 < iVar14)) {
    iVar14 = 0;
    local_70 = 0;
    local_68 = 0;
    lVar13 = 0;
    do {
      puVar1 = (undefined8 *)((long)param_2 + lVar13 + 8);
      pcVar12 = (char *)*puVar1;
      if (pcVar12 == (char *)0x0) {
        *(undefined8 *)((long)puVar8 + lVar13 + 8) = 0;
LAB_010a90b4:
        s = (c_char *)puVar1[1];
joined_r0x010a90b8:
        if (s == (c_char *)0x0) goto LAB_010a8fe8;
LAB_010a90bc:
        uVar10 = strlen(s);
        if (param_1 == 0) {
          dest = (____u8)sqlite3Malloc(uVar10 + 1);
        }
        else {
          dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar10 + 1);
        }
        if (dest != (____u8)0x0) {
          memcpyFast(dest,s,uVar10 + 1);
        }
      }
      else {
        lVar9 = exprDup(param_1,pcVar12,param_3,0);
        cVar6 = *pcVar12;
        *(long *)((long)puVar8 + lVar13 + 8) = lVar9;
        if ((cVar6 != -0x4f) || (lVar9 == 0)) goto LAB_010a90b4;
        lVar11 = *(long *)(lVar9 + 0x18);
        if (lVar11 != 0) {
          local_70 = *(long *)(pcVar12 + 0x18);
          *(long *)(lVar9 + 0x10) = lVar11;
          s = (c_char *)puVar1[1];
          local_68 = lVar11;
          goto joined_r0x010a90b8;
        }
        lVar11 = *(long *)(pcVar12 + 0x10);
        if (lVar11 != local_70) {
          if (lVar11 == 0) {
            local_68 = 0;
          }
          else {
            local_68 = exprDup(param_1,lVar11,param_3,0);
          }
          *(long *)(lVar9 + 0x18) = local_68;
          local_70 = lVar11;
        }
        *(long *)(lVar9 + 0x10) = local_68;
        s = (c_char *)puVar1[1];
        if (s != (c_char *)0x0) goto LAB_010a90bc;
LAB_010a8fe8:
        dest = (____u8)0x0;
      }
      uVar4 = *(undefined1 *)(puVar1 + 2);
      iVar14 = iVar14 + 1;
      *(____u8 *)((long)puVar8 + lVar13 + 0x10) = dest;
      *(undefined1 *)((long)puVar8 + lVar13 + 0x18) = uVar4;
      bVar5 = *(byte *)((long)puVar8 + lVar13 + 0x19);
      bVar3 = *(byte *)((long)puVar1 + 0x11) & 3;
      *(byte *)((long)puVar8 + lVar13 + 0x19) = bVar5 & 0xf8 | bVar3;
      bVar2 = *(byte *)((long)puVar1 + 0x11) & 0x20;
      *(byte *)((long)puVar8 + lVar13 + 0x19) = bVar5 & 0xd8 | bVar3 | bVar2;
      *(byte *)((long)puVar8 + lVar13 + 0x19) =
           bVar5 & 200 | bVar3 | bVar2 | *(byte *)((long)puVar1 + 0x11) & 0x10;
      *(undefined4 *)((long)puVar8 + lVar13 + 0x1c) = *(undefined4 *)((long)puVar1 + 0x14);
      lVar13 = lVar13 + 0x18;
    } while (iVar14 < *param_2);
  }
  return puVar8;
}

