
void FUN_1400c21a0(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  ulonglong *puVar2;
  longlong lVar3;
  longlong lVar4;
  longlong *plVar5;
  undefined1 *puVar6;
  longlong *plVar7;
  longlong *plVar8;
  char *pcVar9;
  undefined1 *puVar10;
  ulonglong uVar11;
  longlong lVar12;
  undefined8 local_c8 [16];
  longlong local_48;
  
  puVar2 = (ulonglong *)*param_3;
  if (puVar2 == (ulonglong *)0x0) {
LAB_1400c21ee:
    puVar6 = (undefined1 *)0x0;
  }
  else if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
    puVar6 = (undefined1 *)puVar2[2];
  }
  else {
    if (((uint)puVar2[1] & 1) != 0) goto LAB_1400c21ee;
    puVar6 = (undefined1 *)FUN_140033110(puVar2,1);
  }
  puVar10 = &DAT_1400fd294;
  if (puVar6 != (undefined1 *)0x0) {
    puVar10 = puVar6;
  }
  lVar3 = *(longlong *)(*param_1 + 0x28);
  pcVar9 = "no such database: %s";
  if (0 < (longlong)*(int *)(lVar3 + 0x28)) {
    lVar4 = *(longlong *)(lVar3 + 0x20);
    uVar11 = 0;
    pcVar9 = "cannot detach database %s";
LAB_1400c2252:
    plVar5 = *(longlong **)(lVar4 + 8 + uVar11 * 0x20);
    local_48 = lVar3;
    if (plVar5 != (longlong *)0x0) {
      plVar8 = (longlong *)(uVar11 * 0x20 + lVar4);
      lVar12 = 0;
      do {
        bVar1 = *(byte *)(*plVar8 + lVar12);
        if (bVar1 == puVar10[lVar12]) {
          if ((ulonglong)bVar1 == 0) {
            if (((1 < uVar11) && (pcVar9 = "database %s is locked", (char)plVar5[2] == '\0')) &&
               ((int)plVar5[3] == 0)) {
              plVar7 = *(longlong **)(*(longlong *)(lVar4 + 0x38) + 0x40);
              if (plVar7 != (longlong *)0x0) {
                lVar3 = plVar8[3];
                do {
                  lVar4 = plVar7[2];
                  if (*(longlong *)(lVar4 + 0x30) == lVar3) {
                    *(undefined8 *)(lVar4 + 0x30) = *(undefined8 *)(lVar4 + 0x28);
                  }
                  plVar7 = (longlong *)*plVar7;
                } while (plVar7 != (longlong *)0x0);
              }
              FUN_140032110(plVar5);
              plVar8[1] = 0;
              plVar8[3] = 0;
              FUN_140054c20(local_48);
              return;
            }
            goto LAB_1400c2354;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)puVar10[lVar12]])
        goto LAB_1400c2240;
        lVar12 = lVar12 + 1;
      } while( true );
    }
    goto LAB_1400c2245;
  }
LAB_1400c2354:
  FUN_140005f30(0x80,(longlong)local_c8,(undefined1 (*) [16])pcVar9,(double)puVar10);
  *(undefined4 *)((longlong)param_1 + 0x24) = 1;
  FUN_14000d980((longlong *)*param_1,local_c8,-1,'\x01',(undefined *)0xffffffffffffffff);
  return;
LAB_1400c2240:
  if (uVar11 == 0) {
    lVar12 = 0;
    do {
      bVar1 = (&DAT_1400ff83a)[lVar12];
      if (bVar1 == puVar10[lVar12]) {
        if ((ulonglong)bVar1 == 0) goto LAB_1400c2354;
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)puVar10[lVar12]]) break;
      lVar12 = lVar12 + 1;
    } while( true );
  }
LAB_1400c2245:
  uVar11 = uVar11 + 1;
  if (uVar11 == (longlong)*(int *)(lVar3 + 0x28)) goto LAB_1400c234d;
  goto LAB_1400c2252;
LAB_1400c234d:
  pcVar9 = "no such database: %s";
  goto LAB_1400c2354;
}

