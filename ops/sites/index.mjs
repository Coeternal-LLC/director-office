import { DurableObject } from "cloudflare:workers";
import { serve } from "./worker.mjs";
export class Inventory extends DurableObject {
  fetch(request) { return serve(request,this.env,this.ctx.storage); }
}
export default {
  fetch(request,env){ return env.INVENTORY.getByName("sites").fetch(request); }
};
