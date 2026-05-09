import {CliArgStream} from "./CliArgStream.js";

export type ArgBlockRule =
    | string
    | ((arg: string, stream: CliArgStream<any>) => boolean);