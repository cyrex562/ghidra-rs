
uint FUN_140018ec0(longlong *param_1,char *param_2,uint param_3,undefined4 *param_4,
                  undefined4 *param_5)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  longlong *plVar6;
  longlong lVar7;
  
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = 0xffffffff;
  }
  if (param_5 != (undefined4 *)0x0) {
    *param_5 = 0xffffffff;
  }
  if (3 < param_3) {
    return 0x15;
  }
  uVar3 = 0xc;
  if ((param_2 == (char *)0x0) || (*param_2 == '\0')) {
LAB_140018fe9:
    *(undefined4 *)(param_1 + 0x52) = 0;
    uVar3 = FUN_140019070((longlong)param_1,uVar3,param_3,param_4,param_5);
    *(uint *)(param_1 + 10) = uVar3;
    if ((uVar3 != 0) || (param_1[0x32] != 0)) {
      FUN_140020a40(param_1,uVar3);
    }
    if ((uVar3 == 0) && (uVar4 = 0, *(char *)((longlong)param_1 + 99) == '\0')) {
      iVar2 = (int)param_1[0x1b];
      goto joined_r0x000140019032;
    }
  }
  else {
    if (0 < (int)param_1[5]) {
      uVar5 = (ulonglong)((int)param_1[5] - 1);
      plVar6 = (longlong *)(uVar5 * 0x20 + param_1[4]);
      do {
        uVar3 = (uint)uVar5;
        if (*plVar6 != 0) {
          lVar7 = 0;
          do {
            bVar1 = *(byte *)(*plVar6 + lVar7);
            if (bVar1 == param_2[lVar7]) {
              if ((ulonglong)bVar1 == 0) {
                if (-1 < (int)uVar3) goto LAB_140018fe9;
                goto LAB_140018fc9;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)param_2[lVar7]]) break;
            lVar7 = lVar7 + 1;
          } while( true );
        }
        if (uVar3 == 0) {
          lVar7 = 0;
          do {
            bVar1 = (&DAT_1400ff83a)[lVar7];
            if (bVar1 == param_2[lVar7]) {
              if ((ulonglong)bVar1 == 0) {
                uVar3 = 0;
                goto LAB_140018fe9;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)param_2[lVar7]]) break;
            lVar7 = lVar7 + 1;
          } while( true );
        }
        plVar6 = plVar6 + -4;
        uVar5 = (ulonglong)(uVar3 - 1);
      } while (0 < (int)uVar3);
    }
LAB_140018fc9:
    uVar3 = 1;
    FUN_14000a390(param_1,1,0x1400fdbd0);
  }
  uVar4 = FUN_1400303b0(param_1,uVar3);
  iVar2 = (int)param_1[0x1b];
joined_r0x000140019032:
  if (iVar2 == 0) {
    *(undefined4 *)(param_1 + 0x33) = 0;
  }
  return uVar4;
}

