
/* WARNING: Removing unreachable block (ram,0x00445438) */
/* WARNING: Removing unreachable block (ram,0x004455c8) */
/* WARNING: Removing unreachable block (ram,0x00445594) */
/* WARNING: Removing unreachable block (ram,0x00445544) */

undefined1 * FUN_00445438(float param_1,undefined8 param_2,double *param_3)

{
  longlong lVar1;
  undefined1 *puVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  char cVar7;
  byte bVar8;
  undefined1 local_res7ef;
  double local_res7f7 [85];
  
  uVar3 = (uint)((ulonglong)(uint)param_1 & 0xffffffff7fffffff);
  if (uVar3 < 0x4dc90fdb) {
    dVar4 = (double)param_1;
    dVar5 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    puVar2 = (undefined1 *)((ulonglong)(longlong)dVar5 >> 0x20);
    dVar6 = dVar4 + dVar5 * -1.5707963109016418 + dVar5 * -1.5893254773528196e-08;
    cVar7 = (dVar6 < -0.7853981852531433) + (-0.7853981852531433 < dVar6) * '\x02' +
            NAN(dVar6) * '\x03';
    *param_3 = dVar6;
    if ((cVar7 == '\0' || cVar7 == '\x02') || cVar7 == '\x03') {
      bVar8 = (dVar6 < 0.7853981852531433) + (0.7853981852531433 < dVar6) * '\x02' +
              NAN(dVar6) * '\x03';
      if (bVar8 < 2 || bVar8 == 3) {
        return puVar2;
      }
      dVar6 = 1.0;
      puVar2 = puVar2 + 1;
    }
    else {
      dVar6 = -1.0;
      puVar2 = puVar2 + -1;
    }
    *param_3 = dVar4 + (dVar5 + dVar6) * -1.5707963109016418 +
               (dVar5 + dVar6) * -1.5893254773528196e-08;
    return puVar2;
  }
  if (0x7f7fffff < uVar3) {
    *param_3 = (double)(param_1 - param_1);
    return (undefined1 *)0x0;
  }
  lVar1 = (((ulonglong)(uint)param_1 & 0xffffffff7fffffff) >> 0x17) - 0x96;
  _local_res7ef = (double)(float)(uVar3 + (int)lVar1 * -0x800000);
  puVar2 = &local_res7ef;
  FUN_00445600(puVar2,local_res7f7,lVar1,1,0);
  if ((int)param_1 < 0) {
    *param_3 = -local_res7f7[0];
    return (undefined1 *)-(longlong)puVar2;
  }
  *param_3 = local_res7f7[0];
  return puVar2;
}

