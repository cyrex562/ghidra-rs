
void vec2_scale(undefined8 *param_1,undefined8 param_2,float param_3)

{
  *param_1 = CONCAT44(param_3 * (float)((ulonglong)param_2 >> 0x20),param_3 * (float)param_2);
  return;
}

